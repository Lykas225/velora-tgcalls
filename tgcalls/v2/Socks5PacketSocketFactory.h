#ifndef TGCALLS_SOCKS5_PACKET_SOCKET_FACTORY_H
#define TGCALLS_SOCKS5_PACKET_SOCKET_FACTORY_H

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#if defined(WEBRTC_POSIX)
#include <sys/socket.h>
#endif
#include <utility>
#include <vector>

#include "../Instance.h"
#include "api/async_dns_resolver.h"
#include "api/environment/environment.h"
#include "api/packet_socket_factory.h"
#include "p2p/base/basic_packet_socket_factory.h"
#include "rtc_base/socket.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/socket_factory.h"

namespace tgcalls {

// A non-blocking SOCKS5 client socket. It connects to the configured local
// proxy first, completes the SOCKS5 CONNECT handshake, and only then exposes
// the stream to WebRTC's AsyncTCPSocket (and, where requested, its TLS wrapper).
class Socks5Socket final : public webrtc::Socket {
public:
    Socks5Socket(std::unique_ptr<webrtc::Socket> socket, Proxy proxy)
    : _socket(std::move(socket)), _proxy(std::move(proxy)) {
        if (_socket) {
            _socket->SubscribeConnectEvent(this, [this](webrtc::Socket *) { onConnect(); });
            _socket->SubscribeReadEvent(this, [this](webrtc::Socket *) { onRead(); });
            _socket->SubscribeWriteEvent(this, [this](webrtc::Socket *) { onWrite(); });
            _socket->SubscribeCloseEvent(this, [this](webrtc::Socket *, int error) { onClose(error); });
        }
    }

    ~Socks5Socket() override {
        if (_socket) {
            _socket->UnsubscribeConnectEvent(this);
            _socket->UnsubscribeReadEvent(this);
            _socket->UnsubscribeWriteEvent(this);
            _socket->UnsubscribeCloseEvent(this);
        }
    }

    webrtc::SocketAddress GetLocalAddress() const override {
        return _socket ? _socket->GetLocalAddress() : webrtc::SocketAddress();
    }

    webrtc::SocketAddress GetRemoteAddress() const override {
        return _target;
    }

    int Bind(const webrtc::SocketAddress &address) override {
        return _socket ? _socket->Bind(address) : fail(ENOTCONN);
    }

    int Connect(const webrtc::SocketAddress &address) override {
        if (!_socket || _phase != Phase::kIdle) {
            return fail(EALREADY);
        }
        if (_proxy.host.empty() || _proxy.port == 0) {
            return fail(EINVAL);
        }

        _target = address;
        _phase = Phase::kConnecting;
        const webrtc::SocketAddress proxyAddress(_proxy.host, _proxy.port);
        const int result = _socket->Connect(proxyAddress);
        if (result < 0) {
            const int error = _socket->GetError();
            if (!webrtc::IsBlockingError(error)) {
                return fail(error ? error : ECONNREFUSED);
            }
        } else if (_socket->GetState() == CS_CONNECTED) {
            onConnect();
        }
        // Socket::Connect follows the non-blocking BSD contract: -1 plus
        // EWOULDBLOCK means the connection is pending. Returning 0 here tells
        // AsyncTCPSocket that the connection is already established, before the
        // SOCKS5 handshake has completed, so WebRTC may start ICE/TLS too early.
        if (_phase == Phase::kFailed) {
            return -1;
        }
        _localError = EWOULDBLOCK;
        return -1;
    }

    int Send(const void *data, size_t size) override {
        if (!_socket || _phase != Phase::kReady) {
            return fail(ENOTCONN);
        }
        return _socket->Send(data, size);
    }

    int SendTo(const void *data, size_t size, const webrtc::SocketAddress &address) override {
        if (address != _target) {
            return fail(EINVAL);
        }
        return Send(data, size);
    }

    int Recv(void *data, size_t size, int64_t *timestamp) override {
        if (!_socket || _phase != Phase::kReady) {
            return fail(ENOTCONN);
        }
        if (_readOffset < _readAhead.size()) {
            const size_t count = std::min(size, _readAhead.size() - _readOffset);
            std::memcpy(data, _readAhead.data() + _readOffset, count);
            _readOffset += count;
            if (_readOffset == _readAhead.size()) {
                _readAhead.clear();
                _readOffset = 0;
            }
            return static_cast<int>(count);
        }
        return _socket->Recv(data, size, timestamp);
    }

    int RecvFrom(void *data, size_t size, webrtc::SocketAddress *address, int64_t *timestamp) override {
        if (!_socket || _phase != Phase::kReady) {
            return fail(ENOTCONN);
        }
        if (_readOffset < _readAhead.size()) {
            const size_t count = std::min(size, _readAhead.size() - _readOffset);
            std::memcpy(data, _readAhead.data() + _readOffset, count);
            if (address) {
                *address = _target;
            }
            _readOffset += count;
            if (_readOffset == _readAhead.size()) {
                _readAhead.clear();
                _readOffset = 0;
            }
            return static_cast<int>(count);
        }
        return _socket->RecvFrom(data, size, address, timestamp);
    }

    int Listen(int backlog) override {
        return _socket ? _socket->Listen(backlog) : fail(ENOTCONN);
    }

    webrtc::Socket *Accept(webrtc::SocketAddress *address) override {
        return _socket ? _socket->Accept(address) : nullptr;
    }

    int Close() override {
        if (!_socket) {
            return 0;
        }
        _phase = Phase::kFailed;
        return _socket->Close();
    }

    int GetError() const override {
        return _localError ? _localError : (_socket ? _socket->GetError() : ENOTCONN);
    }

    void SetError(int error) override {
        _localError = error;
        if (_socket) {
            _socket->SetError(error);
        }
    }

    ConnState GetState() const override {
        if (_phase == Phase::kReady) {
            return CS_CONNECTED;
        }
        if (_phase == Phase::kFailed || !_socket || _socket->GetState() == CS_CLOSED) {
            return CS_CLOSED;
        }
        return CS_CONNECTING;
    }

    int GetOption(Option option, int *value) override {
        return _socket ? _socket->GetOption(option, value) : fail(ENOTCONN);
    }

    int SetOption(Option option, int value) override {
        return _socket ? _socket->SetOption(option, value) : fail(ENOTCONN);
    }

private:
    enum class Phase {
        kIdle,
        kConnecting,
        kSendingGreeting,
        kWaitingGreeting,
        kSendingAuth,
        kWaitingAuth,
        kSendingConnect,
        kWaitingConnect,
        kReady,
        kFailed
    };

    int fail(int error) {
        _localError = error;
        if (_socket) {
            _socket->SetError(error);
        }
        return -1;
    }

    void onConnect() {
        if (_phase != Phase::kConnecting) {
            return;
        }
        _phase = Phase::kSendingGreeting;
        const bool hasCredentials = !_proxy.login.empty() || !_proxy.password.empty();
        _writeBuffer = hasCredentials
            ? std::vector<uint8_t>{5, 2, 0, 2} // no-auth or username/password
            : std::vector<uint8_t>{5, 1, 0};
        _writeOffset = 0;
        flushHandshake();
    }

    void queueConnectRequest() {
        std::string host = _target.hostname();
        if (host.empty()) {
            host = _target.ipaddr().ToString();
        }
        if (host.empty() || host.size() > 255 || !std::all_of(host.begin(), host.end(), [](unsigned char ch) { return ch < 0x80; })) {
            closeWithError(EINVAL);
            return;
        }

        const uint16_t port = _target.port();
        _writeBuffer.clear();
        _writeBuffer.reserve(host.size() + 7);
        _writeBuffer.push_back(5);
        _writeBuffer.push_back(1); // CONNECT
        _writeBuffer.push_back(0);
        _writeBuffer.push_back(3); // Domain name.
        _writeBuffer.push_back(static_cast<uint8_t>(host.size()));
        _writeBuffer.insert(_writeBuffer.end(), host.begin(), host.end());
        _writeBuffer.push_back(static_cast<uint8_t>((port >> 8) & 0xff));
        _writeBuffer.push_back(static_cast<uint8_t>(port & 0xff));
        _writeOffset = 0;
        _phase = Phase::kSendingConnect;
        flushHandshake();
    }

    void flushHandshake() {
        if (!_socket || _phase == Phase::kFailed || _phase == Phase::kReady) {
            return;
        }
        while (_writeOffset < _writeBuffer.size()) {
            const int result = _socket->Send(
                _writeBuffer.data() + _writeOffset,
                _writeBuffer.size() - _writeOffset);
            if (result > 0) {
                _writeOffset += static_cast<size_t>(result);
                continue;
            }
            const int error = _socket->GetError();
            if (result < 0 && webrtc::IsBlockingError(error)) {
                return;
            }
            closeWithError(error ? error : ECONNRESET);
            return;
        }

        if (_phase == Phase::kSendingGreeting) {
            _phase = Phase::kWaitingGreeting;
        } else if (_phase == Phase::kSendingAuth) {
            _phase = Phase::kWaitingAuth;
        } else if (_phase == Phase::kSendingConnect) {
            _phase = Phase::kWaitingConnect;
        }
        _writeBuffer.clear();
        _writeOffset = 0;
        // A proxy can coalesce its greeting and CONNECT responses into one read.
        // Consume buffered CONNECT reply immediately after sending the request.
        if (_phase == Phase::kWaitingConnect && !_readAhead.empty()) {
            processHandshakeInput();
        }
    }

    void onWrite() {
        if (_phase == Phase::kSendingGreeting || _phase == Phase::kSendingAuth || _phase == Phase::kSendingConnect) {
            flushHandshake();
        } else if (_phase == Phase::kReady) {
            NotifyWriteEvent(this);
        }
    }

    void onRead() {
        if (!_socket) {
            return;
        }
        if (_phase == Phase::kReady) {
            NotifyReadEvent(this);
            return;
        }
        if (_phase == Phase::kFailed || _phase == Phase::kIdle || _phase == Phase::kConnecting) {
            return;
        }

        uint8_t buffer[4096];
        while (true) {
            const int count = _socket->Recv(buffer, sizeof(buffer), nullptr);
            if (count > 0) {
                _readAhead.insert(_readAhead.end(), buffer, buffer + count);
                continue;
            }
            if (count == 0) {
                closeWithError(ECONNRESET);
            } else if (!webrtc::IsBlockingError(_socket->GetError())) {
                closeWithError(_socket->GetError() ? _socket->GetError() : ECONNRESET);
            }
            break;
        }
        processHandshakeInput();
    }

    void processHandshakeInput() {
        if (_phase == Phase::kWaitingGreeting) {
            if (_readAhead.size() < 2) {
                return;
            }
            if (_readAhead[0] != 5) {
                closeWithError(EPROTO);
                return;
            }
            const uint8_t method = _readAhead[1];
            eraseReadAhead(2);
            if (method == 0) {
                queueConnectRequest();
                return;
            }
            if (method != 2) {
                closeWithError(EACCES);
                return;
            }
            if (_proxy.login.empty() || _proxy.password.empty()
                    || _proxy.login.size() > 255 || _proxy.password.size() > 255) {
                closeWithError(EACCES);
                return;
            }
            _writeBuffer.clear();
            _writeBuffer.reserve(_proxy.login.size() + _proxy.password.size() + 3);
            _writeBuffer.push_back(1); // RFC 1929 version
            _writeBuffer.push_back(static_cast<uint8_t>(_proxy.login.size()));
            _writeBuffer.insert(_writeBuffer.end(), _proxy.login.begin(), _proxy.login.end());
            _writeBuffer.push_back(static_cast<uint8_t>(_proxy.password.size()));
            _writeBuffer.insert(_writeBuffer.end(), _proxy.password.begin(), _proxy.password.end());
            _writeOffset = 0;
            _phase = Phase::kSendingAuth;
            flushHandshake();
            return;
        }

        if (_phase == Phase::kWaitingAuth) {
            if (_readAhead.size() < 2) {
                return;
            }
            const bool authenticated = _readAhead[0] == 1 && _readAhead[1] == 0;
            eraseReadAhead(2);
            if (!authenticated) {
                closeWithError(EACCES);
                return;
            }
            queueConnectRequest();
            return;
        }

        if (_phase != Phase::kWaitingConnect || _readAhead.size() < 4) {
            return;
        }
        if (_readAhead[0] != 5 || _readAhead[1] != 0) {
            closeWithError(ECONNREFUSED);
            return;
        }

        size_t replySize = 0;
        switch (_readAhead[3]) {
            case 1:
                replySize = 10;
                break;
            case 4:
                replySize = 22;
                break;
            case 3:
                if (_readAhead.size() < 5) {
                    return;
                }
                replySize = 7 + _readAhead[4];
                break;
            default:
                closeWithError(EPROTO);
                return;
        }
        if (_readAhead.size() < replySize) {
            return;
        }
        eraseReadAhead(replySize);
        _phase = Phase::kReady;
        _localError = 0;
        NotifyConnectEvent(this);
        NotifyWriteEvent(this);
        if (!_readAhead.empty()) {
            NotifyReadEvent(this);
        }
    }

    void eraseReadAhead(size_t count) {
        if (count >= _readAhead.size()) {
            _readAhead.clear();
            _readOffset = 0;
            return;
        }
        _readAhead.erase(_readAhead.begin(), _readAhead.begin() + static_cast<std::ptrdiff_t>(count));
    }

    void onClose(int error) {
        closeWithError(error ? error : ECONNRESET);
    }

    void closeWithError(int error) {
        if (_phase == Phase::kFailed) {
            return;
        }
        _phase = Phase::kFailed;
        _localError = error;
        if (_socket) {
            _socket->SetError(error);
        }
        NotifyCloseEvent(this, error);
    }

    std::unique_ptr<webrtc::Socket> _socket;
    Proxy _proxy;
    webrtc::SocketAddress _target;
    Phase _phase = Phase::kIdle;
    std::vector<uint8_t> _writeBuffer;
    size_t _writeOffset = 0;
    std::vector<uint8_t> _readAhead;
    size_t _readOffset = 0;
    int _localError = 0;
};

// This socket factory is used only by BasicPacketSocketFactory's outbound TCP
// path. UDP and listening sockets continue through the ordinary factory.
class Socks5SocketFactory final : public webrtc::SocketFactory {
public:
    Socks5SocketFactory(webrtc::SocketFactory *delegate, Proxy proxy)
    : _delegate(delegate), _proxy(std::move(proxy)) {
    }

    webrtc::Socket *CreateSocket(int family, int type) override {
        if (!_delegate) {
            return nullptr;
        }
        auto socket = _delegate->Create(family, type);
        if (!socket) {
            return nullptr;
        }
        if (type == SOCK_STREAM) {
            return new Socks5Socket(std::move(socket), _proxy);
        }
        return socket.release();
    }

private:
    webrtc::SocketFactory *_delegate = nullptr;
    Proxy _proxy;
};

class Socks5PacketSocketFactory final : public webrtc::PacketSocketFactory {
public:
    Socks5PacketSocketFactory(
        webrtc::SocketFactory *rawSocketFactory,
        std::unique_ptr<webrtc::PacketSocketFactory> delegate,
        Proxy proxy)
    : _delegate(std::move(delegate)),
      _socketFactory(std::make_unique<Socks5SocketFactory>(rawSocketFactory, std::move(proxy))),
      _tcpFactory(std::make_unique<webrtc::BasicPacketSocketFactory>(_socketFactory.get())) {
    }

    std::unique_ptr<webrtc::AsyncPacketSocket> CreateUdpSocket(
        const webrtc::Environment &env, const webrtc::SocketAddress &address,
        uint16_t minPort, uint16_t maxPort) override {
        return _delegate->CreateUdpSocket(env, address, minPort, maxPort);
    }

    std::unique_ptr<webrtc::AsyncListenSocket> CreateServerTcpSocket(
        const webrtc::Environment &env, const webrtc::SocketAddress &localAddress,
        uint16_t minPort, uint16_t maxPort, int options) override {
        return _delegate->CreateServerTcpSocket(env, localAddress, minPort, maxPort, options);
    }

    std::unique_ptr<webrtc::AsyncPacketSocket> CreateClientTcpSocket(
        const webrtc::Environment &env, const webrtc::SocketAddress &localAddress,
        const webrtc::SocketAddress &remoteAddress,
        const webrtc::PacketSocketTcpOptions &options) override {
        return _tcpFactory->CreateClientTcpSocket(env, localAddress, remoteAddress, options);
    }

    std::unique_ptr<webrtc::AsyncPacketSocket> CreateClientUdpSocket(
        const webrtc::Environment &env, const webrtc::SocketAddress &localAddress,
        const webrtc::SocketAddress &remoteAddress, uint16_t minPort, uint16_t maxPort,
        const webrtc::PacketSocketTcpOptions &options) override {
        return _delegate->CreateClientUdpSocket(env, localAddress, remoteAddress, minPort, maxPort, options);
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() override {
        return _delegate->CreateAsyncDnsResolver();
    }

private:
    std::unique_ptr<webrtc::PacketSocketFactory> _delegate;
    // Destruction is reverse declaration order: tcp factory before the socket factory it references.
    std::unique_ptr<Socks5SocketFactory> _socketFactory;
    std::unique_ptr<webrtc::BasicPacketSocketFactory> _tcpFactory;
};

} // namespace tgcalls

#endif // TGCALLS_SOCKS5_PACKET_SOCKET_FACTORY_H
