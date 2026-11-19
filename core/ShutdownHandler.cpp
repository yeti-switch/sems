#include "ShutdownHandler.h"

#include "ShutdownHandlersProcessor.h"
#include "AmLcConfig.h"
#include "AmSessionContainer.h"

ShutdownHandler::ShutdownHandler(const std::string &name, const std::string &queue_name,
                                 AmEventQueueInterface *events_queue)
    : name(name)
    , queue_name(queue_name)
    , events_queue(events_queue)
    , finished(false)
    , shutdown_mode(false)
    , tasks_count(0)
    , processor(AmConfig.shutdown_handlers_processor)
{
    processor.registerShutdownHandler(this);
}

ShutdownHandler::~ShutdownHandler()
{
    processor.unregisterShutdownHandler(this);
}

void ShutdownHandler::checkFinished()
{
    if (!shutdown_mode)
        return;

    tasks_count = get_active_tasks_count();
    if (0 == tasks_count) {
        shutdown_mode = false;
        processor.onHandlerFinished(this);
    }
}

void ShutdownHandler::onShutdownRequested()
{
    shutdown_mode = true;

    checkFinished();
}

void ShutdownHandler::onShutdownCancelled()
{
    shutdown_mode = false;
}

bool ShutdownHandler::postShutdownEvent(AmEvent *ev)
{
    if (events_queue) {
        events_queue->postEvent(ev);
        return true;
    }

    return AmSessionContainer::instance()->postEvent(queue_name, ev);
}
