#include "tcpclient.hpp"

#include <openssl/ssl.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <sstream>
#include <utility>
#include <vector>

#include "http_utils.hpp"
#include "timercontext.hpp"

#ifndef _WIN32
#include <poll.h>
#endif

namespace {

    template<typename Socket>
    void connectWithTimeout(Socket &socket,
                            const boost::asio::ip::tcp::resolver::results_type &endpoints,
                            unsigned short timeoutSeconds,
                            boost::system::error_code &ec) {
        ec = boost::asio::error::host_not_found;

        for (const auto &entry: endpoints) {
            boost::system::error_code ignored;
            socket.close(ignored);

            socket.open(entry.endpoint().protocol(), ec);
            if (ec) continue;

            if (timeoutSeconds == 0) {
                socket.connect(entry.endpoint(), ec);
                if (!ec) return;
                continue;
            }

            socket.native_non_blocking(true, ec);
            if (ec) continue;

            const auto endpoint = entry.endpoint();
            const bool started =
                    ::connect(socket.native_handle(), endpoint.data(),
                              static_cast<int>(endpoint.size())) == 0;
#ifdef _WIN32
            const int connectErr = started ? 0 : WSAGetLastError();
            const bool pending = connectErr == WSAEWOULDBLOCK;
#else
            const int connectErr = started ? 0 : errno;
            const bool pending = connectErr == EINPROGRESS;
#endif
            ec = boost::system::error_code(connectErr, boost::system::system_category());

            if (pending) {
#ifdef _WIN32
                WSAPOLLFD pfd{socket.native_handle(), POLLWRNORM, 0};
                const int ready = WSAPoll(&pfd, 1, timeoutSeconds * 1000);
#else
                pollfd pfd{socket.native_handle(), POLLOUT, 0};
                const int ready = ::poll(&pfd, 1, timeoutSeconds * 1000);
#endif
                if (ready == 0) {
                    ec = boost::asio::error::timed_out;
                } else if (ready < 0) {
#ifdef _WIN32
                    ec = boost::system::error_code(WSAGetLastError(), boost::system::system_category());
#else
                    ec = boost::system::error_code(errno, boost::system::system_category());
#endif
                } else {
                    boost::asio::detail::socket_option::integer<SOL_SOCKET, SO_ERROR> soError;
                    socket.get_option(soError, ec);
                    if (!ec && soError.value() != 0) {
                        ec = boost::system::error_code(soError.value(), boost::system::system_category());
                    }
                }
            }

            if (!ec) {
                socket.native_non_blocking(false, ec);
                if (!ec) return;
            }
        }

        boost::system::error_code ignored;
        socket.close(ignored);
    }

}// namespace

namespace {
    // How much longer than general.timeout the wait for the server's first
    // byte may last. The server buffers the whole response before sending it,
    // so a slow origin needs minutes, while a silent server must still free
    // the worker. With the default 10 s timeout this is 5 minutes; raise it if
    // you download larger files in polling mode, at the price of a silent
    // server holding a worker for longer.
    constexpr int FirstByteTimeoutFactor = 30;
}

TCPClient::TCPClient(boost::asio::io_context &io_context,
                     const std::shared_ptr<Config> &config,
                     const std::shared_ptr<Log> &log)
    : config_(config),
      log_(log),
      io_context_(io_context),
      socket_(io_context),
      sslContext_(boost::asio::ssl::context::tls_client),
      sslSocket_(nullptr),
      tlsEnabled_(false),
      resolver_(io_context),
      timeout_(TimerContext::io()) {
    end_ = false;
}

TCPClient::tcp::socket &TCPClient::socket() { return socket_; }

TCPClient::ssl_stream &TCPClient::sslSocket() { return *sslSocket_; }

bool TCPClient::tlsEnabled() const { return tlsEnabled_; }

bool TCPClient::isOpen() const {
    if (tlsEnabled_ && sslSocket_) return sslSocket_->lowest_layer().is_open();
    return socket_.is_open();
}

bool TCPClient::enableTlsClient() {

    try {
        if (tlsEnabled_) return true;

        sslContext_ = boost::asio::ssl::context(boost::asio::ssl::context::tls_client);

        sslContext_.set_options(
                boost::asio::ssl::context::default_workarounds |
                boost::asio::ssl::context::no_sslv2 |
                boost::asio::ssl::context::no_sslv3);

        SSL_CTX_set_min_proto_version(sslContext_.native_handle(), TLS1_2_VERSION);

        if (config_->agent().tlsVerifyPeer) {
            sslContext_.set_verify_mode(boost::asio::ssl::verify_peer);

            if (!config_->agent().tlsCaFile.empty()) {
                sslContext_.load_verify_file(config_->agent().tlsCaFile);
            }
        } else {
            sslContext_.set_verify_mode(boost::asio::ssl::verify_none);
        }

        if (SSL_CTX_set_cipher_list(
                    sslContext_.native_handle(),
                    "ECDHE-RSA-AES256-GCM-SHA384:"
                    "ECDHE-RSA-AES128-GCM-SHA256:"
                    "ECDHE-RSA-CHACHA20-POLY1305:"
                    "AES256-GCM-SHA384:"
                    "AES128-GCM-SHA256") != 1) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient enableTlsClient] failed to set cipher list",
                        Log::Level::ERROR);
            return false;
        }

#if defined(TLS1_3_VERSION)
        SSL_CTX_set_ciphersuites(
                sslContext_.native_handle(),
                "TLS_AES_256_GCM_SHA384:"
                "TLS_AES_128_GCM_SHA256:"
                "TLS_CHACHA20_POLY1305_SHA256");
#endif

        sslSocket_ = std::make_unique<ssl_stream>(io_context_, sslContext_);
        tlsEnabled_ = true;
        return true;

    } catch (std::exception &error) {
        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient enableTlsClient] " + error.what(),
                    Log::Level::ERROR);
        return false;
    }
}

bool TCPClient::doConnect(const std::string &dstIp, unsigned short dstPort) {
    try {
        if (tlsEnabled_ && sslSocket_ && sslSocket_->lowest_layer().is_open()) {
            return true;
        }

        if (!tlsEnabled_ && socket_.is_open()) {
            return true;
        }

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doConnect] [DST " + dstIp + ":" +
                            std::to_string(dstPort) + "]",
                    Log::Level::DEBUG);

        boost::system::error_code error_code;

        auto endpoints = resolver_.resolve(
                dstIp,
                std::to_string(dstPort),
                error_code);

        if (error_code) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doConnect] resolve error: " +
                                error_code.message(),
                        Log::Level::ERROR);
            return false;
        }

        resetTimeout();

        if (tlsEnabled_) {
            sslSocket_ = std::make_unique<ssl_stream>(io_context_, sslContext_);
            closed_ = false;

            connectWithTimeout(sslSocket_->lowest_layer(), endpoints,
                               config_->general().timeout, error_code);
        } else {
            socket_ = tcp::socket(io_context_);
            closed_ = false;

            connectWithTimeout(socket_, endpoints,
                               config_->general().timeout, error_code);
        }

        cancelTimeout();

        if (error_code) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doConnect] connect error: " +
                                error_code.message(),
                        Log::Level::ERROR);
            socketShutdown();
            return false;
        }

        {
            // Nagle holds a small write back until the previous data is acked,
            // which costs a full round trip on a high-latency link.
            boost::system::error_code noDelayError;
            if (tlsEnabled_ && sslSocket_) {
                sslSocket_->lowest_layer().set_option(boost::asio::ip::tcp::no_delay(true), noDelayError);
            } else {
                socket_.set_option(boost::asio::ip::tcp::no_delay(true), noDelayError);
            }
            if (!noDelayError) {
                log_->write("[" + to_string(uuid_) +
                                    "] [TCPClient doConnect] TCP_NODELAY enabled",
                            Log::Level::DEBUG);
            }
        }

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doConnect] connected",
                    Log::Level::DEBUG);

        return true;

    } catch (const std::exception &ex) {
        cancelTimeout();

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doConnect] exception: " + ex.what(),
                    Log::Level::ERROR);

        socketShutdown();
        return false;
    }
}

bool TCPClient::doHandshakeClient() {
    try {
        if (!tlsEnabled_ || !sslSocket_) {
            return true;
        }

        if (!sslSocket_->lowest_layer().is_open()) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doHandshakeClient] socket is not open",
                        Log::Level::ERROR);
            socketShutdown();
            return false;
        }

        std::string sniHost = config_->randomFakeUrl();

        auto pos = sniHost.find("://");
        if (pos != std::string::npos) {
            sniHost = sniHost.substr(pos + 3);
        }

        pos = sniHost.find('/');
        if (pos != std::string::npos) {
            sniHost = sniHost.substr(0, pos);
        }

        pos = sniHost.find(':');
        if (pos != std::string::npos) {
            sniHost = sniHost.substr(0, pos);
        }

        if (!sniHost.empty()) {
            if (!SSL_set_tlsext_host_name(
                        sslSocket_->native_handle(),
                        sniHost.c_str())) {
                log_->write("[" + to_string(uuid_) +
                                    "] [TLS] Failed to set SNI: " + sniHost,
                            Log::Level::ERROR);
                socketShutdown();
                return false;
            }

            static const unsigned char alpn[] = {
                    0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'};

            if (SSL_set_alpn_protos(
                        sslSocket_->native_handle(),
                        alpn,
                        sizeof(alpn)) != 0) {
                log_->write("[" + to_string(uuid_) +
                                    "] [TLS] Failed to set ALPN http/1.1",
                            Log::Level::ERROR);
                socketShutdown();
                return false;
            }

            log_->write("[" + to_string(uuid_) +
                                "] [TLS] Starting client handshake with SNI: " +
                                sniHost,
                        Log::Level::DEBUG);
        }

        boost::system::error_code error;
        resetTimeout();

        sslSocket_->handshake(
                boost::asio::ssl::stream_base::client,
                error);

        cancelTimeout();

        if (error) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doHandshakeClient] handshake error: " +
                                error.message(),
                        Log::Level::ERROR);
            socketShutdown();
            return false;
        }

        log_->write("[" + to_string(uuid_) +
                            "] [TLS] Client handshake completed",
                    Log::Level::DEBUG);

        const unsigned char *selected = nullptr;
        unsigned int selectedLen = 0;

        SSL_get0_alpn_selected(
                sslSocket_->native_handle(),
                &selected,
                &selectedLen);

        if (selected != nullptr && selectedLen > 0) {
            std::string negotiated(
                    reinterpret_cast<const char *>(selected),
                    selectedLen);

            log_->write("[" + to_string(uuid_) +
                                "] [TLS] Negotiated ALPN: " + negotiated,
                        Log::Level::DEBUG);
        } else {
            log_->write("[" + to_string(uuid_) +
                                "] [TLS] No ALPN negotiated",
                        Log::Level::DEBUG);
        }

        return true;

    } catch (const std::exception &ex) {
        cancelTimeout();

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doHandshakeClient] exception: " +
                            ex.what(),
                    Log::Level::ERROR);

        socketShutdown();
        return false;
    }
}

void TCPClient::writeBuffer(boost::asio::streambuf &buffer) {
    moveStreambuf(buffer, writeBuffer_);
}

bool TCPClient::doWrite(boost::asio::streambuf &buffer) {
    try {
        writeBuffer_.consume(writeBuffer_.size());
        moveStreambuf(buffer, writeBuffer_);

        if (!isOpen()) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doWrite] socket is not open",
                        Log::Level::DEBUG);
            socketShutdown();
            return false;
        }

        if (writeBuffer_.size() == 0) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doWrite] empty write buffer",
                        Log::Level::DEBUG);
            socketShutdown();
            return false;
        }

        boost::system::error_code error;

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doWrite] " +
                            (tlsEnabled_ && sslSocket_ ? "[SSL]" : "[TCP]") +
                            " [Bytes " + std::to_string(writeBuffer_.size()) + "]",
                    Log::Level::DEBUG);

        // Write in slices, re-arming the idle deadline before each one: a large
        // body over a slow link must not be killed while it is still making
        // progress.
        while (writeBuffer_.size() > 0 && !error) {
            resetTimeout();

            const auto data = writeBuffer_.data();
            const auto chunk = boost::asio::buffer(
                    data.data(),
                    std::min(data.size(), WriteSliceBytes));

            const std::size_t written =
                    (tlsEnabled_ && sslSocket_)
                            ? sslSocket_->write_some(chunk, error)
                            : socket_.write_some(chunk, error);

            if (error) {
                break;
            }

            if (written == 0) {
                error = boost::asio::error::operation_aborted;
                break;
            }

            writeBuffer_.consume(written);
        }

        cancelTimeout();

        if (error) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doWrite] [error] " + error.message(),
                        Log::Level::DEBUG);
            socketShutdown();
            return false;
        }

        return true;

    } catch (const std::exception &ex) {
        cancelTimeout();

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doWrite] [catch] " + ex.what(),
                    Log::Level::DEBUG);

        socketShutdown();
        return false;
    }
}

bool TCPClient::doReadAgent() {
    boost::system::error_code error;

    try {
        {
            std::lock_guard<std::mutex> lock(mutex_);

            readBuffer_.consume(readBuffer_.size());
            buffer_.consume(buffer_.size());

            if (!isOpen()) {
                log_->write("[" + to_string(uuid_) +
                                    "] [TCPClient doReadAgent] Socket is not OPEN",
                            Log::Level::DEBUG);
                return false;
            }
        }

        if (tlsEnabled_ && !sslSocket_) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doReadAgent] SSL socket is null",
                        Log::Level::DEBUG);
            socketShutdown();
            return false;
        }

        auto readSome = [this](boost::asio::mutable_buffer buffer,
                               boost::system::error_code &error) -> std::size_t {
            // Re-arm before every read: the deadline means "the server went
            // silent", not "the whole payload arrived in time".
            resetTimeout();
            return (tlsEnabled_ && sslSocket_) ? sslSocket_->read_some(buffer, error)
                                               : socket_.read_some(buffer, error);
        };

        // Headers first, then the payload body. The server always frames
        // payloads with Content-Length, so no size cap and no read-until-close.
        //
        // The server sends nothing until it has the whole response from the
        // origin, so the first byte can take much longer than the timeout.
        // Bound that wait generously - a silent server must not pin this
        // worker forever - and let readSome re-arm the normal timeout before
        // every read once bytes flow.
        resetTimeout(std::chrono::seconds(config_->general().timeout * FirstByteTimeoutFactor));
        if (tlsEnabled_ && sslSocket_) {
            boost::asio::read_until(*sslSocket_, readBuffer_, "\r\n\r\n", error);
        } else {
            boost::asio::read_until(socket_, readBuffer_, "\r\n\r\n", error);
        }

        const bool ok = !error && http_utils::readRemainingHttpBodyImpl(readBuffer_, error, readSome);

        cancelTimeout();

        if (!ok) {
            if (error == boost::asio::error::operation_aborted) {
                log_->write("[" + to_string(uuid_) +
                                    "] [TCPClient doReadAgent] [aborted]",
                            Log::Level::DEBUG);
            } else if (error == boost::asio::error::eof) {
                log_->write("[" + to_string(uuid_) +
                                    "] [TCPClient doReadAgent] [EOF] Connection closed by peer.",
                            Log::Level::TRACE);
            } else {
                log_->write("[" + to_string(uuid_) +
                                    "] [TCPClient doReadAgent] [error] " + error.message(),
                            Log::Level::ERROR);
            }

            socketShutdown();
            return false;
        }

        if (readBuffer_.size() == 0) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doReadAgent] empty read buffer",
                        Log::Level::DEBUG);
            socketShutdown();
            return false;
        }

        copyStreambuf(readBuffer_, buffer_);
        return true;

    } catch (const std::exception &ex) {
        cancelTimeout();

        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doReadAgent] [catch read] " + ex.what(),
                    Log::Level::DEBUG);

        socketShutdown();
        return false;
    }
}

void TCPClient::doReadServer(bool expectBody) {
    boost::system::error_code error;
    end_ = false;
    readBuffer_.consume(readBuffer_.size());

    try {
        if (!isOpen()) {
            log_->write("[" + to_string(uuid_) +
                                "] [TCPClient doReadServer] Socket is not OPEN",
                        Log::Level::DEBUG);
            return;
        }

        for (;;) {
            // Bytes may already be buffered (a final response coalesced behind
            // an interim 1xx reply); only read when the buffer is empty.
            if (readBuffer_.size() == 0) {
                std::array<char, 16384> temp{};
                resetTimeout();

                std::size_t bytes = 0;
                if (tlsEnabled_ && sslSocket_) {
                    bytes = sslSocket_->read_some(boost::asio::buffer(temp), error);
                } else {
                    bytes = socket_.read_some(boost::asio::buffer(temp), error);
                }

                cancelTimeout();

                if (error == boost::asio::error::eof) {
                    socketShutdown();
                    return;
                } else if (error) {
                    log_->write("[" + to_string(uuid_) +
                                        "] [TCPClient doReadServer] [error] " + error.message(),
                                Log::Level::ERROR);
                    socketShutdown();
                    return;
                }

                if (bytes == 0) {
                    end_ = true;
                    return;
                }

                std::ostream os(&readBuffer_);
                os.write(temp.data(), static_cast<std::streamsize>(bytes));

                end_ = false;
            }

            // A proxied HTTP response can arrive split across reads; complete
            // headers and body so the local client is not short-changed. Raw
            // tunnel data (polling mode) has no status line and passes through.
            std::string current = streambufToString(readBuffer_);
            if (current.rfind("HTTP/", 0) != 0) {
                break;
            }

            resetTimeout();
            if (current.find("\r\n\r\n") == std::string::npos) {
                if (tlsEnabled_ && sslSocket_) {
                    boost::asio::read_until(*sslSocket_, readBuffer_, "\r\n\r\n", error);
                } else {
                    boost::asio::read_until(socket_, readBuffer_, "\r\n\r\n", error);
                }
                if (error && error != boost::asio::error::eof) {
                    cancelTimeout();
                    socketShutdown();
                    return;
                }
            }

            current = streambufToString(readBuffer_);
            int status = 0;
            const auto sp = current.find(' ');
            if (sp != std::string::npos) {
                status = std::atoi(current.substr(sp + 1, 3).c_str());
            }

            // Interim responses (e.g. 100 Continue) are not the final reply.
            // Drop only the interim reply; bytes packed behind it (a coalesced
            // final response) are reparsed on the next pass without a read.
            if (status >= 100 && status < 200) {
                cancelTimeout();
                readBuffer_.consume(current.find("\r\n\r\n") + 4);
                continue;
            }

            // HEAD replies and 204/304 carry no body.
            if (expectBody && status >= 200 && status != 204 && status != 304) {
                auto readSome = [this](boost::asio::mutable_buffer b,
                                       boost::system::error_code &e) -> std::size_t {
                    // Re-arm before every read: the deadline means "the origin
                    // went silent", not "the whole body arrived in time".
                    resetTimeout();
                    return (tlsEnabled_ && sslSocket_)
                                   ? sslSocket_->read_some(b, e)
                                   : socket_.read_some(b, e);
                };
                // No size cap: this is the user's own download. A reply with
                // neither a length nor chunking ends when the origin closes.
                http_utils::readRemainingHttpBodyImpl(readBuffer_, error, readSome, 0, true);
                if (error) {
                    cancelTimeout();
                    socketShutdown();
                    return;
                }
            }
            cancelTimeout();
            break;
        }

        copyStreambuf(readBuffer_, buffer_);

    } catch (std::exception &error) {
        cancelTimeout();
        log_->write("[" + to_string(uuid_) +
                            "] [TCPClient doReadServer] [catch read] " + error.what(),
                    Log::Level::DEBUG);
        socketShutdown();
    }
}

void TCPClient::resetTimeout() {
    resetTimeout(std::chrono::seconds(config_->general().timeout));
}

void TCPClient::resetTimeout(std::chrono::seconds seconds) {
    if (!config_->general().timeout) return;
    if (shutdownForced_) return;

    timeout_.expires_after(seconds);
    timeout_.async_wait(
            [self = shared_from_this()](const boost::system::error_code &error) {
                self->onTimeout(error);
            });
}

void TCPClient::cancelTimeout() {
    if (config_->general().timeout) timeout_.cancel();
}

void TCPClient::onTimeout(const boost::system::error_code &error) {
    if (error == boost::asio::error::operation_aborted) {
        return;
    }

    log_->write("[" + to_string(uuid_) +
                        "] [TCPClient onTimeout] timeout expired",
                Log::Level::TRACE);

    emergencyShutdown();
}

void TCPClient::emergencyShutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_ || shutdownForced_.exchange(true)) return;

    timeout_.cancel();
    forceSocketShutdown(socket_);
    if (sslSocket_) forceSocketShutdown(sslSocket_->lowest_layer());
}

void TCPClient::socketShutdown() {
    boost::system::error_code ec;

    std::lock_guard<std::mutex> lock(mutex_);

    if (closed_) return;
    closed_ = true;

    cancelTimeout();

    if (sslSocket_) {
        log_->write("[" + to_string(uuid_) + "] [TCPClient socketShutdown] [SSL]",
                    Log::Level::DEBUG);

        auto &lowest = sslSocket_->lowest_layer();

        lowest.cancel(ec);
        ec.clear();

        if (lowest.is_open()) {
            lowest.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
            ec.clear();

            lowest.close(ec);
        }
    }

    if (socket_.is_open()) {
        log_->write("[" + to_string(uuid_) + "] [TCPClient socketShutdown] [TCP]",
                    Log::Level::DEBUG);

        socket_.cancel(ec);
        ec.clear();

        socket_.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        ec.clear();

        socket_.close(ec);
    }

    tlsEnabled_ = false;
}
