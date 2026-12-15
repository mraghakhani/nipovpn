#pragma once

#include <array>
#include <atomic>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/bind/bind.hpp>
#include <boost/uuid/uuid.hpp>
#include <boost/uuid/uuid_generators.hpp>
#include <boost/uuid/uuid_io.hpp>
#include <chrono>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "agenthandler.hpp"
#include "general.hpp"
#include "serverhandler.hpp"
#include "udprelay.hpp"
#include "usage.hpp"

class TCPConnection : public std::enable_shared_from_this<TCPConnection> {
public:
    using pointer = std::shared_ptr<TCPConnection>;
    using ssl_stream = boost::asio::ssl::stream<boost::asio::ip::tcp::socket>;

    static pointer create(boost::asio::io_context &io_context,
                          const std::shared_ptr<Config> &config,
                          const std::shared_ptr<Log> &log,
                          TCPClient::pointer client) {
        auto conn = pointer(new TCPConnection(io_context, config, log, client));
        {
            std::lock_guard<std::mutex> lock(allMutex_);
            conn->allIndex_ = all_.size();
            all_.push_back(conn);
        }
        return conn;
    }

    ~TCPConnection();

    boost::asio::ip::tcp::socket &socket();
    inline TCPClient::pointer client() const { return client_; }
    ssl_stream &tlsSocket();

    bool initTlsServerContext();

    inline void writeBuffer(boost::asio::streambuf &buffer) {
        moveStreambuf(buffer, writeBuffer_);
    }

    inline const boost::asio::streambuf &readBuffer() & { return readBuffer_; }

    inline boost::uuids::uuid uuid() const { return uuid_; }

    void startAgent();
    void startServer();

    void doReadAgent();
    void doReadServer();
    void handleReadAgent(const boost::system::error_code &error, size_t bytes_transferred);
    void handleReadServer(const boost::system::error_code &error, size_t bytes_transferred);

    void socketShutdown();

    void resetTimeout();
    void cancelTimeout();

    // Writes writeBuffer_ in slices, re-arming the idle deadline before each
    // one: a large body over a slow link must not be killed while it is still
    // making progress.
    void asyncWriteBuffer(bool useTls,
                          const std::function<void(const boost::system::error_code &)> &done);

    void writeBufferChunk(bool useTls,
                          const std::function<void(const boost::system::error_code &, std::size_t)> &handler);

    // Timer-thread side of the timeout: raw shutdown(2) only, to wake a
    // worker blocked in a synchronous operation. The worker then runs the
    // full socketShutdown() when its operation returns.
    void emergencyShutdown();
    static void emergencyShutdownAll();

    static std::size_t revokeUsers(const std::vector<std::string> &users);

    void enableDirectTunnelMode();

    void relayClientToServer();
    void relayServerToClient();

    void relayAgentToTarget();
    void relayTargetToAgent();

    // One direction of a relay. Reads keep flowing while writes drain in
    // order, so a slow writer no longer stalls the reader (and with it the
    // peer's receive window). Only one read is ever in flight, which keeps
    // the byte order; writes go out front to back.
    struct RelayPipe {
        using Buffer = std::shared_ptr<std::array<char, BufferSize>>;
        static constexpr std::size_t kMaxQueued = 3;

        std::deque<std::pair<Buffer, std::size_t>> ready;
        std::vector<Buffer> spare;
        bool reading = false;
        bool writing = false;
        bool stopped = false;
    };

    using RelayReadStart = std::function<void(
            std::array<char, BufferSize> &,
            const std::function<void(const boost::system::error_code &, std::size_t)> &)>;

    using RelayWriteStart = std::function<void(
            const char *,
            std::size_t,
            const std::function<void(const boost::system::error_code &)> &)>;

    void pumpRelay(RelayPipe &pipe,
                   bool account,
                   const RelayReadStart &startRead,
                   const RelayWriteStart &startWrite);

    std::mutex relayMutex_;

    inline void asyncWriteToAgentConnection(
            const char *data,
            std::size_t bytes,
            std::function<void(const boost::system::error_code &)> done);

    inline void asyncReadFromAgentConnection(
            std::array<char, BufferSize> &buffer,
            std::function<void(const boost::system::error_code &, std::size_t)> done);

    inline void asyncWriteToAgentServerConnection(
            const char *data,
            std::size_t bytes,
            std::function<void(const boost::system::error_code &)> done);

    inline void asyncReadFromAgentServerConnection(
            std::array<char, BufferSize> &buffer,
            std::function<void(const boost::system::error_code &, std::size_t)> done);

private:
    explicit TCPConnection(boost::asio::io_context &io_context,
                           const std::shared_ptr<Config> &config,
                           const std::shared_ptr<Log> &log,
                           TCPClient::pointer client);

    bool handleSocks5Handshake();
    bool readExactFromClient(void *data, std::size_t size);

    void onTimeout(const boost::system::error_code &error);

    // Bytes handed to the kernel but not yet delivered to the peer. A write
    // completes as soon as the kernel accepts it, so a slow reader can still
    // be draining a finished write when the idle deadline fires.
    std::size_t unsentBytes();

    void startTunnelReadFromClient();
    void startTunnelPollServer();
    std::optional<std::string> postTunnelAction(const std::string &action, const std::string &rawBody);
    void abortTunnel(const std::string &reason);
    void closeTunnelSession();

    void trackUser(const std::string &user);

    void startUdpAssociate();
    void watchUdpControl();

    void startServerUdpStream(const std::string &user);
    void readUdpFromAgent();
    void queueUdpToAgent(std::string body);
    void writeUdpNext();

    boost::asio::ip::tcp::socket socket_;
    boost::asio::ssl::context sslContext_;
    std::unique_ptr<ssl_stream> tlsSocket_;

    std::shared_ptr<Config> config_;
    std::shared_ptr<Log> log_;
    boost::asio::io_context &io_context_;
    TCPClient::pointer client_;

    boost::asio::streambuf readBuffer_;
    boost::asio::streambuf writeBuffer_;

    boost::asio::steady_timer timeout_;
    boost::asio::steady_timer pollTimer_;
    boost::asio::strand<boost::asio::io_context::executor_type> strand_;

    boost::uuids::uuid uuid_;
    std::mutex mutex_;

    bool end_;
    std::atomic_bool connect_{false};
    bool tunnelMode_;
    bool tunnelClosed_;
    bool pollInProgress_;
    unsigned int pollDelayMs_;
    std::atomic_bool closed_{false};
    std::atomic_bool shutdownForced_{false};
    // Serializes socketShutdown() (worker) against emergencyShutdown()
    // (timer thread) so a close can never race a raw shutdown.
    std::mutex shutdownMutex_;

    std::string userHint_;
    std::string trackedUser_;
    std::shared_ptr<Usage::Counter> usage_;

    static std::mutex registryMutex_;
    static std::unordered_map<std::string, std::vector<std::weak_ptr<TCPConnection>>> byUser_;

    static std::mutex allMutex_;
    static std::vector<std::weak_ptr<TCPConnection>> all_;
    std::size_t allIndex_ = 0;

    bool udpAssociate_ = false;
    // Set when this local connection speaks SOCKS5 (always in socks5 mode,
    // decided by the first byte in mixed mode). Selects the SOCKS5 reply.
    bool socks5Conn_ = false;
    UdpAssociation::pointer udp_;
    UdpSession::pointer udpSession_;
    std::string udpPending_;
    std::deque<std::string> udpWriteQueue_;
    std::size_t udpWriteBytes_ = 0;

    std::array<char, BufferSize> downstreamBuf_;
    std::array<char, BufferSize> upstreamBuf_;

    RelayPipe downstream_;
    RelayPipe upstream_;

    // Progress the timer thread may read without racing the worker.
    std::atomic<std::size_t> bytesWritten_{0};
    std::atomic_bool writeInFlight_{false};

    // What the last expiry saw, to tell a draining peer from a stalled one.
    std::size_t lastUnsentBytes_ = 0;
    std::size_t lastBytesWritten_ = 0;
    // One extra window granted after the send queue drains.
    int drainGrace_ = 0;
};