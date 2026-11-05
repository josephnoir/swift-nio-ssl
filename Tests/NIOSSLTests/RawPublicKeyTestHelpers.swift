//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

@_implementationOnly import CNIOBoringSSL
import NIOCore
import NIOEmbedded
import NIOTLS

@testable import NIOSSL

/// Generates a P-256 key, as the private key to present and the public key the peer should see.
func makeP256Identity() -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
    makeIdentity(takingOwnershipOf: generateECPrivateKey())
}

/// Generates a 2048-bit RSA key, as the private key to present and the public key the peer should see.
func makeRSAIdentity() -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
    makeIdentity(takingOwnershipOf: generateRSAPrivateKey())
}

/// Generates keys of types that can't authenticate a TLS peer as a raw public key: X25519 can't sign, and TLS doesn't
/// use P-224.
func makeIdentitiesThatCannotAuthenticateTLS() -> [(
    name: String, privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey
)] {
    let x25519 = makeIdentity(takingOwnershipOf: EVP_PKEY_generate_from_alg(EVP_pkey_x25519())!)
    let p224 = makeIdentity(takingOwnershipOf: generateECPrivateKey(curveNID: NID_secp224r1))
    return [("X25519", x25519.privateKey, x25519.publicKey), ("P-224", p224.privateKey, p224.publicKey)]
}

private func makeIdentity(
    takingOwnershipOf pkey: OpaquePointer
) -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
    let publicKey = try! NIOSSLPublicKey(bytes: spkiDER(of: pkey), format: .der)
    return (NIOSSLPrivateKey.fromUnsafePointer(takingOwnership: pkey), publicKey)
}

/// Records what `nioSSL_peerAuthenticatedRawPublicKey()` returns when the handshake completes and when the channel
/// becomes inactive, because an application can ask at either point.
///
/// A result is `nil` until its event arrives, and a failed lookup stays a `.failure`. So neither can be mistaken for
/// a peer without a key.
final class PeerAuthenticatedRawPublicKeyRecorder: ChannelInboundHandler {
    typealias InboundIn = Any

    private(set) var atHandshakeCompleted: Result<NIOSSLPublicKey?, Error>?
    private(set) var atChannelInactive: Result<NIOSSLPublicKey?, Error>?

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? TLSUserEvent, case .handshakeCompleted = event {
            self.atHandshakeCompleted = Result {
                try context.pipeline.syncOperations.nioSSL_peerAuthenticatedRawPublicKey()
            }
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.atChannelInactive = Result { try context.pipeline.syncOperations.nioSSL_peerAuthenticatedRawPublicKey() }
        context.fireChannelInactive()
    }
}

/// A NIOSSL client and server wired back to back in memory. Each pipeline ends with a
/// HandshakeCompletedHandler, an ErrorCatcher<Error> (both from TLSConfigurationTest.swift, so
/// failures are recorded rather than thrown) and a PeerAuthenticatedRawPublicKeyRecorder.
final class InMemoryTLSPair {
    let client: EmbeddedChannel
    let server: EmbeddedChannel
    let clientHandler: NIOSSLClientHandler
    let serverHandler: NIOSSLServerHandler
    let clientRecorder = PeerAuthenticatedRawPublicKeyRecorder()
    let serverRecorder = PeerAuthenticatedRawPublicKeyRecorder()

    private let clientHandshake = HandshakeCompletedHandler()
    private let serverHandshake = HandshakeCompletedHandler()
    private let clientErrorCatcher = ErrorCatcher<Error>()
    private let serverErrorCatcher = ErrorCatcher<Error>()

    var clientHandshakeSucceeded: Bool { self.clientHandshake.handshakeSucceeded }
    var serverHandshakeSucceeded: Bool { self.serverHandshake.handshakeSucceeded }
    var clientErrors: [Error] { self.clientErrorCatcher.errors }
    var serverErrors: [Error] { self.serverErrorCatcher.errors }

    init(clientConfiguration: TLSConfiguration, serverConfiguration: TLSConfiguration) throws {
        self.client = EmbeddedChannel()
        self.server = EmbeddedChannel()
        self.clientHandler = try NIOSSLClientHandler(
            context: NIOSSLContext(configuration: clientConfiguration),
            serverHostname: nil
        )
        self.serverHandler = try NIOSSLServerHandler(context: NIOSSLContext(configuration: serverConfiguration))
        try self.client.pipeline.syncOperations.addHandlers(
            self.clientHandler,
            self.clientHandshake,
            self.clientErrorCatcher,
            self.clientRecorder
        )
        try self.server.pipeline.syncOperations.addHandlers(
            self.serverHandler,
            self.serverHandshake,
            self.serverErrorCatcher,
            self.serverRecorder
        )
    }

    deinit {
        // An open connection only closes once NIOSSL's shutdown times out, so let it.
        for channel in [self.client, self.server] {
            channel.close(promise: nil)
            channel.embeddedEventLoop.advanceTime(by: .hours(1))
        }
    }

    /// Connects the client to the server, then shuttles bytes until neither side has output.
    func handshake() throws {
        try connectInMemory(client: self.client, server: self.server)
    }
}

/// A TLS client or server driven directly through BoringSSL, to see what NIOSSL presents, or to present
/// what NIOSSL never would.
///
/// The peer verifies nothing. Its custom verify callback accepts whatever NIOSSL presents, and BoringSSL
/// records it in the session.
final class RawBoringSSLPeer {
    enum ClientCertificateRequest {
        case none
        case optional
        case required
    }

    struct Configuration {
        var isServer: Bool
        var minimumVersion: CInt = TLS1_2_VERSION
        var maximumVersion: CInt = TLS1_3_VERSION
        /// The `TLSEXT_cert_type_*` values the peer accepts from NIOSSL, in preference order.
        var acceptedPeerCertTypes: [UInt8] = [UInt8(TLSEXT_cert_type_x509)]
        /// A raw public key to present without holding its private key, like an attacker that copied a
        /// pinned key. The peer signs the handshake with 64 zero bytes.
        var forgedRawPublicKey: NIOSSLPublicKey? = nil
        var certificateChain: [NIOSSLCertificate] = []
        var privateKey: NIOSSLPrivateKey? = nil
        /// Only used by servers.
        var clientCertificateRequest: ClientCertificateRequest = .none
        /// Offers only a raw public key as the client certificate type, without holding one. BoringSSL then
        /// negotiates raw public keys and sends no key. Only used by clients.
        var offersRawPublicKeyWithoutHavingOne = false
        /// A raw public key to present, signing with this private key.
        var rawPublicKeyIdentity: NIOSSLPrivateKey? = nil
        /// Keeps the sessions that NIOSSL issues in `receivedSessions`. Only used by clients.
        var collectsSessions = false
        /// A session of an earlier connection, to offer for resumption. Only used by clients.
        var sessionToResume: RawBoringSSLSession? = nil
    }

    private let ssl: OpaquePointer
    /// Holds the bytes from NIOSSL. Owned by `ssl`.
    private let readBIO: OpaquePointer
    /// Holds the bytes for NIOSSL. Owned by `ssl`.
    private let writeBIO: OpaquePointer
    /// Signs for `Configuration.forgedRawPublicKey`. BoringSSL only borrows it, so it must outlive `ssl`.
    private let forgedKeyMethod: UnsafeMutablePointer<SSL_PRIVATE_KEY_METHOD>
    private let collectsSessions: Bool

    private(set) var isHandshakeComplete = false

    /// Set once `SSL_do_handshake` fails fatally.
    private(set) var handshakeError: String? = nil

    /// The sessions NIOSSL issued, if `Configuration.collectsSessions` is set.
    private(set) var receivedSessions: [RawBoringSSLSession] = []

    /// Whether the handshake resumed a session instead of authenticating NIOSSL anew.
    var isSessionReused: Bool {
        SSL_session_reused(self.ssl) == 1
    }

    /// The `TLSEXT_cert_type_*` value of what NIOSSL presented.
    var peerCertificateType: CInt {
        SSL_get_peer_cert_type(self.ssl)
    }

    /// The raw public key NIOSSL presented, if it presented one.
    var peerRawPublicKey: NIOSSLPublicKey? {
        guard let key = SSL_get0_peer_rpk(self.ssl) else {
            return nil
        }
        // The pointer is borrowed, and the wrapper releases a reference when it goes away.
        EVP_PKEY_up_ref(key)
        return NIOSSLPublicKey.fromInternalPointer(takingOwnership: key)
    }

    /// The `TLS1_*_VERSION` of the connection.
    var negotiatedVersion: CInt {
        SSL_version(self.ssl)
    }

    init(_ configuration: Configuration) {
        let context = SSL_CTX_new(TLS_method())!
        defer {
            // The SSL holds its own reference.
            SSL_CTX_free(context)
        }
        precondition(SSL_CTX_set_min_proto_version(context, UInt16(configuration.minimumVersion)) == 1)
        precondition(SSL_CTX_set_max_proto_version(context, UInt16(configuration.maximumVersion)) == 1)
        precondition(
            SSL_CTX_set1_accepted_peer_cert_types(
                context,
                configuration.acceptedPeerCertTypes,
                configuration.acceptedPeerCertTypes.count
            ) == 1
        )

        let verifyMode: CInt
        if configuration.isServer {
            switch configuration.clientCertificateRequest {
            case .none:
                verifyMode = SSL_VERIFY_NONE
            case .optional:
                verifyMode = SSL_VERIFY_PEER
            case .required:
                verifyMode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
            }
        } else {
            verifyMode = SSL_VERIFY_PEER
        }
        SSL_CTX_set_custom_verify(context, verifyMode) { _, _ in ssl_verify_ok }

        if configuration.offersRawPublicKeyWithoutHavingOne {
            precondition(SSL_CTX_set1_available_client_cert_types(context, [UInt8(TLSEXT_cert_type_rpk)], 1) == 1)
        }
        let forgedKeyMethod = UnsafeMutablePointer<SSL_PRIVATE_KEY_METHOD>.allocate(capacity: 1)
        forgedKeyMethod.initialize(to: SSL_PRIVATE_KEY_METHOD(sign: signWithZeros, decrypt: nil, complete: nil))
        if let forgedKey = configuration.forgedRawPublicKey {
            let credential = forgedKey.withUnsafeEVPPKEYPointer {
                SSL_CREDENTIAL_new_raw_public_key_custom($0, forgedKeyMethod)
            }!
            precondition(SSL_CTX_add1_credential(context, credential) == 1)
            SSL_CREDENTIAL_free(credential)
        }
        if let identity = configuration.rawPublicKeyIdentity {
            let credential = identity.withUnsafeMutableEVPPKEYPointer { SSL_CREDENTIAL_new_raw_public_key($0) }!
            precondition(SSL_CTX_add1_credential(context, credential) == 1)
            SSL_CREDENTIAL_free(credential)
        }
        if configuration.collectsSessions {
            // BoringSSL clients only hand out TLS 1.3 sessions through this callback.
            SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_CLIENT)
            SSL_CTX_sess_set_new_cb(context) { ssl, session in
                guard let ssl, let session, let peer = SSL_get_ex_data(ssl, rawBoringSSLPeerIndex) else {
                    return 0
                }
                Unmanaged<RawBoringSSLPeer>.fromOpaque(peer).takeUnretainedValue().receivedSessions.append(
                    RawBoringSSLSession(takingOwnership: session)
                )
                // We took ownership of the session.
                return 1
            }
        }
        if let leaf = configuration.certificateChain.first {
            precondition(leaf.withUnsafeMutableX509Pointer { SSL_CTX_use_certificate(context, $0) } == 1)
        }
        for certificate in configuration.certificateChain.dropFirst() {
            precondition(certificate.withUnsafeMutableX509Pointer { SSL_CTX_add1_chain_cert(context, $0) } == 1)
        }
        if let privateKey = configuration.privateKey {
            precondition(privateKey.withUnsafeMutableEVPPKEYPointer { SSL_CTX_use_PrivateKey(context, $0) } == 1)
        }

        self.ssl = SSL_new(context)!
        self.readBIO = BIO_new(BIO_s_mem())!
        self.writeBIO = BIO_new(BIO_s_mem())!
        self.forgedKeyMethod = forgedKeyMethod
        self.collectsSessions = configuration.collectsSessions
        SSL_set_bio(self.ssl, self.readBIO, self.writeBIO)
        // For the session callback. `ssl` doesn't outlive `self`, so it doesn't need a reference.
        precondition(SSL_set_ex_data(self.ssl, rawBoringSSLPeerIndex, Unmanaged.passUnretained(self).toOpaque()) == 1)
        if let session = configuration.sessionToResume {
            precondition(SSL_set_session(self.ssl, session.pointer) == 1)
        }
        if configuration.isServer {
            SSL_set_accept_state(self.ssl)
        } else {
            SSL_set_connect_state(self.ssl)
        }
    }

    deinit {
        SSL_free(self.ssl)
        // The SSL held the last reference to a credential that uses the method.
        self.forgedKeyMethod.deallocate()
    }

    /// Feeds NIOSSL's bytes to the peer, drives `SSL_do_handshake` and returns the bytes for NIOSSL.
    func process(_ input: [UInt8]) -> [UInt8] {
        if !input.isEmpty {
            let written = input.withUnsafeBytes { BIO_write(self.readBIO, $0.baseAddress, CInt($0.count)) }
            precondition(Int(written) == input.count)
        }

        if !self.isHandshakeComplete && self.handshakeError == nil {
            // NIOSSL uses this thread's error queue as well, so start from an empty one.
            ERR_clear_error()
            let result = SSL_do_handshake(self.ssl)
            if result == 1 {
                self.isHandshakeComplete = true
            } else {
                let error = SSL_get_error(self.ssl, result)
                if error != SSL_ERROR_WANT_READ {
                    let errorStack = BoringSSLError.buildErrorStack().map { $0.description }
                    self.handshakeError = "SSL_get_error \(error): \(errorStack.joined(separator: "; "))"
                }
            }
        }

        if self.isHandshakeComplete && self.collectsSessions {
            // Only `SSL_read` processes the session tickets that arrive after the handshake. This also reads, and
            // drops, up to a kilobyte of application data.
            var buffer = [UInt8](repeating: 0, count: 1024)
            _ = buffer.withUnsafeMutableBytes { SSL_read(self.ssl, $0.baseAddress, CInt($0.count)) }
        }

        let pending = BIO_pending(self.writeBIO)
        if pending == 0 {
            return []
        }
        var output = [UInt8](repeating: 0, count: pending)
        let read = output.withUnsafeMutableBytes { BIO_read(self.writeBIO, $0.baseAddress, CInt($0.count)) }
        precondition(Int(read) == pending)
        return output
    }
}

/// The `SSL` ex_data index under which a `RawBoringSSLPeer` stores itself, so BoringSSL's callbacks can find it.
private let rawBoringSSLPeerIndex = SSL_get_ex_new_index(0, nil, nil, nil, nil)

/// A session that a `RawBoringSSLPeer` client received, to resume with another one.
final class RawBoringSSLSession {
    /// The `SSL_SESSION`, of which this object owns a reference.
    fileprivate let pointer: OpaquePointer

    fileprivate init(takingOwnership pointer: OpaquePointer) {
        self.pointer = pointer
    }

    deinit {
        SSL_SESSION_free(self.pointer)
    }
}

/// The `sign` of `RawBoringSSLPeer`'s forged key: without the private key, it can only make up a signature.
private func signWithZeros(
    ssl: OpaquePointer?,
    out: UnsafeMutablePointer<UInt8>?,
    outLength: UnsafeMutablePointer<Int>?,
    maxOut: Int,
    signatureAlgorithm: UInt16,
    in: UnsafePointer<UInt8>?,
    inLength: Int
) -> ssl_private_key_result_t {
    let signatureLength = 64
    guard let out, let outLength, maxOut >= signatureLength else {
        return ssl_private_key_failure
    }
    out.initialize(repeating: 0, count: signatureLength)
    outLength.pointee = signatureLength
    return ssl_private_key_success
}

/// Shuttles bytes between `channel` and `peer` until neither side produces output.
///
/// End `channel`'s pipeline with an `ErrorCatcher<Error>`: it records handshake errors, which would
/// otherwise be thrown from here.
func interactInMemory(channel: EmbeddedChannel, peer: RawBoringSSLPeer) throws {
    var workToDo = true
    while workToDo {
        channel.embeddedEventLoop.run()

        var bytesForPeer: [UInt8] = []
        while let buffer = try channel.readOutbound(as: ByteBuffer.self) {
            bytesForPeer += buffer.readableBytesView
        }
        let bytesForChannel = peer.process(bytesForPeer)
        if !bytesForChannel.isEmpty {
            try channel.writeInbound(channel.allocator.buffer(bytes: bytesForChannel))
        }

        workToDo = !bytesForPeer.isEmpty || !bytesForChannel.isEmpty
    }
}

/// A custom private key for an RSA certificate that can only sign with RSA-PSS SHA-256.
///
/// It never signs: the tests that use it negotiate the raw public key, or never get a context.
final class RSAOnlyCustomKey: NIOSSLCustomPrivateKey, Hashable {
    let derBytes: [UInt8]

    var signatureAlgorithms: [SignatureAlgorithm] {
        [.rsaPssRsaeSha256]
    }

    init(derBytes: [UInt8]) {
        self.derBytes = derBytes
    }

    func sign(channel: Channel, algorithm: SignatureAlgorithm, data: ByteBuffer) -> EventLoopFuture<ByteBuffer> {
        fatalError("unused")
    }

    func decrypt(channel: Channel, data: ByteBuffer) -> EventLoopFuture<ByteBuffer> {
        fatalError("unused")
    }

    static func == (lhs: RSAOnlyCustomKey, rhs: RSAOnlyCustomKey) -> Bool {
        lhs.derBytes == rhs.derBytes
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(self.derBytes)
    }
}
