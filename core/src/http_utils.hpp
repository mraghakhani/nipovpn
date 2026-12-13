#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <sstream>
#include <string>
#include <string_view>

#include "general.hpp"

namespace http_utils {

    inline std::string makeHostPort(const std::string &host, uint16_t port) {
        if (host.find(':') != std::string::npos &&
            !(host.size() >= 2 && host.front() == '[' && host.back() == ']')) {
            return "[" + host + "]:" + std::to_string(port);
        }

        return host + ":" + std::to_string(port);
    }

    inline std::string toLowerCopy(std::string value) {
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });

        return value;
    }

    inline std::string trimCopy(std::string value) {
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
            value.erase(value.begin());
        }

        while (!value.empty() &&
               (value.back() == ' ' ||
                value.back() == '\t' ||
                value.back() == '\r' ||
                value.back() == '\n')) {
            value.pop_back();
        }

        return value;
    }

    inline std::string extractHeaders(const std::string &message) {
        const auto pos = message.find("\r\n\r\n");
        if (pos == std::string::npos) {
            return {};
        }

        return message.substr(0, pos + 4);
    }

    inline std::string extractBody(const std::string &message) {
        const auto pos = message.find("\r\n\r\n");
        if (pos == std::string::npos) {
            return {};
        }

        return message.substr(pos + 4);
    }

    inline bool parseContentLength(const std::string &headers, std::size_t &value) {
        std::istringstream iss(headers);
        std::string line;

        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            const auto lower = toLowerCopy(line);
            if (lower.rfind("content-length:", 0) == 0) {
                auto raw = line.substr(std::string("Content-Length:").size());
                raw.erase(0, raw.find_first_not_of(" \t"));

                try {
                    value = static_cast<std::size_t>(std::stoull(raw));
                    return true;
                } catch (...) {
                    return false;
                }
            }
        }

        return false;
    }

    inline bool isChunked(const std::string &headers) {
        std::istringstream iss(headers);
        std::string line;

        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            const auto lower = toLowerCopy(line);
            if (lower.rfind("transfer-encoding:", 0) == 0 &&
                lower.find("chunked") != std::string::npos) {
                return true;
            }
        }

        return false;
    }

    inline std::string getRawHeader(const std::string &headers, const std::string &name) {
        std::istringstream iss(headers);
        std::string line;

        const std::string prefix = toLowerCopy(name) + ":";

        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            const std::string lower = toLowerCopy(line);
            if (lower.rfind(prefix, 0) == 0) {
                return trimCopy(line.substr(name.size() + 1));
            }
        }

        return {};
    }

    // The bytes of buf from `from` to the end, without copying.
    // boost::asio::streambuf keeps its input in one contiguous buffer.
    // The caller guarantees from <= buf.size().
    inline std::string_view bytesFrom(const boost::asio::streambuf &buf, std::size_t from) {
        const char *data = static_cast<const char *>(buf.data().data());
        return {data + from, buf.size() - from};
    }

    // Add an explicit Content-Length to a message whose body ended at
    // connection close, so the receiver knows where the body stops and does
    // not have to wait for a close that may never come.
    inline void addContentLength(boost::asio::streambuf &buf) {
        const std::string_view all = bytesFrom(buf, 0);
        const auto headerEnd = all.find("\r\n\r\n");
        if (headerEnd == std::string_view::npos) return;

        std::string reframed;
        reframed.reserve(all.size() + 32);
        reframed.append(all.substr(0, headerEnd));
        reframed.append("\r\nContent-Length: ");
        reframed.append(std::to_string(all.size() - headerEnd - 4));
        reframed.append("\r\n\r\n");
        reframed.append(all.substr(headerEnd + 4));

        // Build first, consume second: the view points into buf.
        buf.consume(buf.size());
        std::ostream os(&buf);
        os.write(reframed.data(), static_cast<std::streamsize>(reframed.size()));
    }

    // Reads the rest of an HTTP body into buf, which already holds the headers
    // and whatever body bytes arrived with them. Three framings exist:
    //
    //   Content-Length  exactly that many bytes
    //   chunked         size line + data, repeated, then optional trailers
    //   until close     the body ends when the peer closes (responses only)
    //
    // readSome supplies the bytes. It must re-arm the caller's deadline before
    // every read, so the timeout means "the peer went silent" and not "the
    // whole transfer must finish in time".
    //
    // The announced length is never pre-allocated and the bytes are never
    // copied into a second buffer, so a peer cannot exhaust memory by
    // announcing a huge body.
    //
    // maxBodyBytes   0 means no limit.
    // readUntilClose responses may be framed by connection close; requests
    //                never are, because a request without a length has no body.
    template<typename ReadSome>
    inline bool readRemainingHttpBodyImpl(boost::asio::streambuf &buf,
                                          boost::system::error_code &ec,
                                          const ReadSome &readSome,
                                          std::size_t maxBodyBytes = 0,
                                          bool readUntilClose = false) {
        const std::string_view all = bytesFrom(buf, 0);
        const auto headerEnd = all.find("\r\n\r\n");
        const std::size_t bodyStart =
                (headerEnd == std::string_view::npos) ? all.size() : headerEnd + 4;
        const std::string headers(all.substr(0, bodyStart));

        // Append up to `limit` bytes from the peer and return how many were
        // added. Returns 0 when the read failed, the stream ended, or the body
        // grew past maxBodyBytes; the reason is left in ec.
        auto readMore = [&](std::size_t limit = 64 * 1024) -> std::size_t {
            std::array<char, 64 * 1024> tmp{};
            const std::size_t n =
                    readSome(boost::asio::buffer(tmp.data(), std::min(tmp.size(), limit)), ec);

            if (ec) return 0;
            if (n == 0) {
                ec = boost::asio::error::eof;
                return 0;
            }

            std::ostream os(&buf);
            os.write(tmp.data(), static_cast<std::streamsize>(n));

            if (maxBodyBytes && buf.size() - bodyStart > maxBodyBytes) {
                ec = boost::asio::error::message_size;
                return 0;
            }
            return n;
        };

        std::size_t contentLength = 0;

        if (parseContentLength(headers, contentLength)) {
            if (maxBodyBytes && contentLength > maxBodyBytes) {
                ec = boost::asio::error::message_size;
                return false;
            }

            // Read only up to the announced length: whatever follows the body
            // belongs to the next message on the connection.
            std::size_t remaining =
                    contentLength - std::min(contentLength, buf.size() - bodyStart);

            while (remaining > 0) {
                const std::size_t n = readMore(remaining);
                if (n == 0) return false;
                remaining -= n;
            }

            return true;
        }

        if (isChunked(headers)) {
            // A chunk size line is a handful of hex digits, optionally followed
            // by extensions. Anything longer is hostile input, and copying it
            // would double memory use on a large body.
            constexpr std::size_t MaxSizeLineBytes = 1024;

            std::size_t pos = bodyStart;

            for (;;) {
                const std::string_view unread = bytesFrom(buf, pos);
                const auto lineEnd = unread.find("\r\n");

                if (lineEnd == std::string_view::npos) {
                    if (unread.size() > MaxSizeLineBytes) {
                        ec = boost::asio::error::invalid_argument;
                        return false;
                    }
                    if (readMore() == 0) return false;
                    continue;
                }

                if (lineEnd > MaxSizeLineBytes) {
                    ec = boost::asio::error::invalid_argument;
                    return false;
                }

                std::string sizeLine(unread.substr(0, lineEnd));
                const auto extension = sizeLine.find(';');
                if (extension != std::string::npos) sizeLine.resize(extension);

                char *end = nullptr;
                const unsigned long long chunkSize = std::strtoull(sizeLine.c_str(), &end, 16);
                if (end == sizeLine.c_str() || *end != '\0') {
                    ec = boost::asio::error::invalid_argument;
                    return false;
                }

                if (chunkSize == 0) {
                    // Last chunk. Trailers, if any, end at a blank line.
                    if (unread.find("\r\n\r\n", lineEnd) != std::string_view::npos) return true;
                    if (readMore() == 0) return false;
                    continue;
                }

                const std::size_t available = unread.size() - (lineEnd + 2);
                if (chunkSize <= available && available - chunkSize >= 2) {
                    // The whole chunk and its CRLF are here: step over them.
                    pos += lineEnd + 2 + static_cast<std::size_t>(chunkSize) + 2;
                    continue;
                }

                if (readMore() == 0) return false;
            }
        }

        if (readUntilClose) {
            // An origin that promises to keep the connection open cannot frame
            // a body by closing it, so such a reply has no body - and waiting
            // for a close would stall until the deadline. Anything else may
            // still be framed by a close, so read until it happens. Some
            // proxies put the promise on Proxy-Connection instead.
            const std::string connection = toLowerCopy(getRawHeader(headers, "Connection"));
            const std::string proxyConnection =
                    toLowerCopy(getRawHeader(headers, "Proxy-Connection"));
            const bool keepAlive =
                    (connection.find("keep-alive") != std::string::npos ||
                     proxyConnection.find("keep-alive") != std::string::npos) &&
                    connection.find("close") == std::string::npos &&
                    proxyConnection.find("close") == std::string::npos;
            if (keepAlive) {
                // Bodyless: say so explicitly, or the receiver waits for a
                // close that this connection will never make.
                addContentLength(buf);
                return true;
            }

            while (readMore() > 0) {
                // keep reading
            }
            if (ec != boost::asio::error::eof) return false;  // a clean close is the normal end

            addContentLength(buf);
            return true;
        }

        return true;  // no body
    }

}// namespace http_utils
