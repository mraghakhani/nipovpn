#include "tcpserver.hpp"

#include <atomic>
#include <chrono>

TCPServer::TCPServer(boost::asio::io_context &io_context,
                     const std::shared_ptr<Config> &config,
                     const std::shared_ptr<Log> &log)
    : config_(config),
      log_(log),
      io_context_(io_context),
      acceptor_(io_context,
                boost::asio::ip::tcp::endpoint(
                        boost::asio::ip::make_address(config->listenIp()),
                        config->listenPort())) {
    acceptor_.set_option(boost::asio::socket_base::reuse_address(true));
    startAccept();
}

void TCPServer::startAccept() {
    auto client = TCPClient::create(io_context_, config_, log_);
    auto connection = TCPConnection::create(io_context_, config_, log_, client);

    acceptor_.async_accept(
            connection->socket(),
            [this, connection](const boost::system::error_code &error) {
                handleAccept(connection, error);
            });
}

void TCPServer::handleAccept(
        TCPConnection::pointer connection,
        const boost::system::error_code &error) {
    startAccept();

    try {
        if (error) {
            log_->write("[TCPServer handleAccept] Error: " + error.message(), Log::Level::ERROR);
            return;
        }

        // Nagle holds a small write back until the previous data is acked,
        // which costs a full round trip on a high-latency link. Relay traffic
        // is a stream of small writes, so disable it.
        boost::system::error_code noDelayError;
        connection->socket().set_option(boost::asio::ip::tcp::no_delay(true), noDelayError);
        if (!noDelayError) {
            log_->write("[TCPServer handleAccept] TCP_NODELAY enabled", Log::Level::DEBUG);
        }

        if (config_->runMode() == RunMode::server) {
            if (config_->general().tlsEnable) {
                if (!connection->initTlsServerContext()) {
                    log_->write("[TCPServer handleAccept] TLS server context init failed", Log::Level::ERROR);
                    connection->socketShutdown();
                    return;
                }

                connection->tlsSocket().lowest_layer() = std::move(connection->socket());

                // Async handshake: a client that connects and sends nothing
                // must not park a worker thread. The connection timeout runs
                // on a dedicated timer thread and force-closes stalled
                // handshakes, which completes this operation with an error.
                connection->resetTimeout();
                connection->tlsSocket().async_handshake(
                        boost::asio::ssl::stream_base::server,
                        [this, connection](const boost::system::error_code &hsError) {
                            connection->cancelTimeout();
                            if (hsError) {
                                log_->write("[TCPServer handleAccept] TLS server handshake failed",
                                            Log::Level::ERROR);
                                connection->socketShutdown();
                                return;
                            }
                            try {
                                connection->startServer();
                            } catch (...) {
                                connection->socketShutdown();
                            }
                        });
                return;
            }

            connection->startServer();
        } else {
            connection->startAgent();
        }
    } catch (const std::exception &ex) {
        log_->write("[TCPServer handleAccept] Exception: " + std::string(ex.what()), Log::Level::ERROR);
        connection->socketShutdown();
    } catch (...) {
        log_->write("[TCPServer handleAccept] Unknown exception", Log::Level::ERROR);
        connection->socketShutdown();
    }
}