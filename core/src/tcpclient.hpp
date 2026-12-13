#pragma once

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/uuid/uuid.hpp>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include "config.hpp"
#include "general.hpp"
#include "http.hpp"
#include "log.hpp"

class TCPClient : public std::enable_shared_from_this<TCPClient> {
public:
    using pointer = std::shared_ptr<TCPClient>;
    using tcp = boost::asio::ip::tcp;
    using ssl_stream = boost::asio::ssl::stream<tcp::socket>;

    static pointer create(boost::asio::io_context &io_context,
                          const std::shared_ptr<Config> &config,
                          const std::shared_ptr<Log> &log) {
        return pointer(new TCPClient(io_context, config, log));
    }

    tcp::socket &socket();
    ssl_stream &sslSocket();

    bool tlsEnabled() const;
    bool isOpen() const;

    bool enableTlsClient();
    bool doHandshakeClient();
    bool doConnect(const std::string &dstIp, unsigned short dstPort);

    void writeBuffer(boost::asio::streambuf &buffer);

    inline boost::asio::streambuf &writeBuffer() & { return writeBuffer_; }

    inline boost::asio::streambuf &readBuffer() & { return readBuffer_; }

    bool doReadAgent();
    bool doWrite(boost::asio::streambuf &buffer);
    void doReadServer(bool expectBody = true);

    void socketShutdown();

    // Timer-thread side of the timeout: raw shutdown(2) only, waking a
    // worker blocked in a synchronous operation on this client's socket.
    void emergencyShutdown();

    boost::uuids::uuid uuid() const { return uuid_; }
    bool ended() const { return end_; }

    boost::uuids::uuid uuid_;
    bool end_;

private:
    explicit TCPClient(boost::asio::io_context &io_context,
                       const std::shared_ptr<Config> &config,
                       const std::shared_ptr<Log> &log);

    void resetTimeout();
    void resetTimeout(std::chrono::seconds seconds);
    void cancelTimeout();
    void onTimeout(const boost::system::error_code &error);

    std::shared_ptr<Config> config_;
    std::shared_ptr<Log> log_;
    boost::asio::io_context &io_context_;

    tcp::socket socket_;
    boost::asio::ssl::context sslContext_;
    std::unique_ptr<ssl_stream> sslSocket_;
    bool tlsEnabled_;

    boost::asio::streambuf buffer_;
    boost::asio::streambuf writeBuffer_;
    boost::asio::streambuf readBuffer_;

    tcp::resolver resolver_;
    boost::asio::steady_timer timeout_;
    mutable std::mutex mutex_;
    bool closed_ = false;
    std::atomic_bool shutdownForced_{false};
};