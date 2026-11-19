#pragma once

#include "AmThread.h"
#include "ShutdownHandler.h"
#include "AmArg.h"

#include <vector>

class ShutdownHandlersProcessor {
    std::vector<ShutdownHandler *> handlers;
    AmMutex                        mutex;
    bool                           shutdown_requested = false;

    void shutdownIfFinished();

  public:
    void registerShutdownHandler(ShutdownHandler *handler);
    void unregisterShutdownHandler(ShutdownHandler *handler);
    void onHandlerFinished(ShutdownHandler *handler);

    void onShutdownRequested();
    void onShutdownCancelled();

    bool postShutdownEvent(const std::string &queue_name, AmEvent *ev);

    void getStatus(AmArg &status);
};
