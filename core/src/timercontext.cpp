#include "timercontext.hpp"

boost::asio::io_context TimerContext::io_;
boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
        TimerContext::guard_{boost::asio::make_work_guard(io_)};
std::thread TimerContext::thread_;

boost::asio::io_context &TimerContext::io() { return io_; }

void TimerContext::start() {
    if (!thread_.joinable()) {
        thread_ = std::thread([] { io_.run(); });
    }
}

void TimerContext::stop() {
    io_.stop();
    if (thread_.joinable()) {
        thread_.join();
    }
    // Drain queued handlers NOW: they capture shared_ptr<TCPConnection>/
    // <TCPClient>, whose destructors touch the Runner's io_context (strand).
    // If left queued, they would run at static destruction of io_ — after
    // the Runner is gone — and use freed memory. Release the work guard so
    // run() returns once the queue is empty.
    guard_.reset();
    io_.restart();
    io_.run();
}