#pragma once

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

// Dedicated io_context + thread for connection timeout timers.
//
// Request handling performs synchronous socket operations (TLS handshake,
// body reads, connect) on the worker threads. A timeout timer that lives on
// the same io_context can never fire once every worker is blocked inside
// such an operation, so a single stalled peer could wedge the process
// permanently. Timers therefore run here, on a thread that is never used
// for connection handlers, and wake blocked operations with a raw
// shutdown(2) (see forceSocketShutdown).
class TimerContext {
public:
    static boost::asio::io_context &io();
    static void start();
    static void stop();

private:
    static boost::asio::io_context io_;
    static boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard_;
    static std::thread thread_;
};

// Wake any blocked/pending operation on this socket without touching asio
// object state: shutdown(2) is a plain syscall, safe to issue from the timer
// thread while a worker is inside a synchronous read/write. The owning
// worker still performs the full close (socketShutdown) once its operation
// returns. Callers must hold the same mutex that guards socketShutdown.
inline void forceSocketShutdown(boost::asio::basic_socket<boost::asio::ip::tcp> &sock) {
    if (!sock.is_open()) return;
#ifdef _WIN32
    ::shutdown(sock.native_handle(), SD_BOTH);
#else
    ::shutdown(sock.native_handle(), SHUT_RDWR);
#endif
}