#include "ShutdownHandlersProcessor.h"

#include "AmLcConfig.h"
#include "AmSessionContainer.h"
#include "AmEvent.h"

#include <signal.h>

#include <algorithm>

void ShutdownHandlersProcessor::shutdownIfFinished()
{
    for (auto h : handlers) {
        if (!h->isFinished()) {
            // found handler with active tasks
            return;
        }
    }

    INFO("no active shutdown handlers in graceful shutdown mode. shutdown");
    kill(getpid(), SIGINT);
}

void ShutdownHandlersProcessor::registerShutdownHandler(ShutdownHandler *handler)
{
    AmLock l(mutex);
    handlers.emplace_back(handler);

    if (AmConfig.shutdown_mode)
        handler->setShutdownMode();
}

void ShutdownHandlersProcessor::unregisterShutdownHandler(ShutdownHandler *handler)
{
    AmLock l(mutex);

    auto it = std::find(handlers.begin(), handlers.end(), handler);
    if (it == handlers.end())
        return;

    bool was_finished = handler->isFinished();
    handlers.erase(it);

    if (AmConfig.shutdown_mode && !was_finished)
        shutdownIfFinished();
}

void ShutdownHandlersProcessor::onHandlerFinished(ShutdownHandler *handler)
{
    if (!AmConfig.shutdown_mode)
        return;

    AmLock l(mutex);

    handler->setFinished();

    shutdownIfFinished();
}

void ShutdownHandlersProcessor::onShutdownRequested()
{
    AmLock l(mutex);

    for (auto h : handlers)
        h->clearFinished();

    for (auto h : handlers) {
        if (!AmSessionContainer::instance()->postEvent(h->getQueueName(),
                                                       new AmSystemEvent(AmSystemEvent::GracefulShutdownRequested)))
        {
            // failed to post event to the graceful shutdown handler queue
            // consider it finished
            h->setFinished();
        }
    }

    shutdownIfFinished();
}

void ShutdownHandlersProcessor::onShutdownCancelled()
{
    AmLock l(mutex);

    for (auto h : handlers) {
        h->clearFinished();
        AmSessionContainer::instance()->postEvent(h->getQueueName(),
                                                  new AmSystemEvent(AmSystemEvent::GracefulShutdownCancelled));
    }
}

void ShutdownHandlersProcessor::getStatus(AmArg &status)
{
    status.assertArray();

    AmLock l(mutex);
    for (auto h : handlers) {
        status.push(AmArg());
        AmArg &a           = status.back();
        a["name"]          = h->getName();
        a["queue_name"]    = h->getQueueName();
        a["finished"]      = h->isFinished();
        a["shutdown_mode"] = h->isShutdownMode();
        a["tasks_count"]   = h->isShutdownMode() ? h->getActiveTasksCount() : AmArg();
    }
}
