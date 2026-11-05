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
import XCTest

@testable import NIOSSL

/// Certificate types, as `RawBoringSSLPeer.Configuration.acceptedPeerCertTypes` takes them.
private let x509 = UInt8(TLSEXT_cert_type_x509)
private let rpk = UInt8(TLSEXT_cert_type_rpk)

final class RawPublicKeyTests: XCTestCase {
    func testServerPresentsRawPublicKeyOverTLS13() throws {
        for server in [makeP256Identity(), makeRSAIdentity()] {
            let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))

            let nioSSL = try self.handshake(
                server: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey),
                with: peer
            )

            self.assertHandshakeSucceeded(nioSSL, peer)
            XCTAssertEqual(peer.negotiatedVersion, TLS1_3_VERSION)
            XCTAssertEqual(peer.peerCertificateType, TLSEXT_cert_type_rpk)
            XCTAssertEqual(peer.peerRawPublicKey, server.publicKey)
        }
    }

    func testServerPresentsRawPublicKeyOverTLS12() throws {
        let server = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        configuration.minimumTLSVersion = .tlsv12
        let peer = RawBoringSSLPeer(
            .init(isServer: false, maximumVersion: TLS1_2_VERSION, acceptedPeerCertTypes: [rpk])
        )

        let nioSSL = try self.handshake(server: configuration, with: peer)

        self.assertHandshakeSucceeded(nioSSL, peer)
        XCTAssertEqual(peer.negotiatedVersion, TLS1_2_VERSION)
        XCTAssertEqual(peer.peerCertificateType, TLSEXT_cert_type_rpk)
        XCTAssertEqual(peer.peerRawPublicKey, server.publicKey)
    }

    func testRawPublicKeyServerFactoryDefaults() {
        let key = makeP256Identity().privateKey

        let config = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: key)

        XCTAssertEqual(config.minimumTLSVersion, .tlsv13)
        XCTAssertNil(config.maximumTLSVersion)
        XCTAssertEqual(config.certificateChain, [])
        XCTAssertNil(config.privateKey)
        XCTAssertEqual(config.rawPublicKeyIdentity, key)
        XCTAssertEqual(config.certificateVerification, .none)

        // Everything else is the same as for an X.509 server.
        var x509Config = TLSConfiguration.makeServerConfiguration(certificateChain: [], privateKey: .privateKey(key))
        x509Config.privateKey = nil
        x509Config.minimumTLSVersion = .tlsv13
        x509Config.rawPublicKeyIdentity = key
        XCTAssertTrue(config.bestEffortEquals(x509Config))
    }

    func testDualServerServesBothKindsOfClient() throws {
        let server = self.makeDualServer()

        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))
        let nioSSL = try self.handshake(server: server.configuration, with: peer)
        self.assertHandshakeSucceeded(nioSSL, peer)
        XCTAssertEqual(peer.peerCertificateType, TLSEXT_cert_type_rpk)
        XCTAssertEqual(peer.peerRawPublicKey, server.rawPublicKey)

        var clientConfig = TLSConfiguration.makeClientConfiguration()
        clientConfig.trustRoots = .certificates([server.certificate])
        clientConfig.certificateVerification = .noHostnameVerification
        let pair = try InMemoryTLSPair(clientConfiguration: clientConfig, serverConfiguration: server.configuration)
        try pair.handshake()
        XCTAssertTrue(pair.clientHandshakeSucceeded, "\(pair.clientErrors)")
        XCTAssertTrue(pair.serverHandshakeSucceeded, "\(pair.serverErrors)")
        XCTAssertEqual(pair.clientHandler.peerCertificate, server.certificate)
    }

    func testDualServerUsesRawPublicKeyEvenWhenClientPrefersX509() throws {
        let server = self.makeDualServer()
        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [x509, rpk]))

        let nioSSL = try self.handshake(server: server.configuration, with: peer)

        self.assertHandshakeSucceeded(nioSSL, peer)
        XCTAssertEqual(peer.peerCertificateType, TLSEXT_cert_type_rpk)
        XCTAssertEqual(peer.peerRawPublicKey, server.rawPublicKey)
    }

    func testRawPublicKeyOnlyServerRejectsX509OnlyClient() throws {
        let pair = try InMemoryTLSPair(
            clientConfiguration: .makeClientConfiguration(),
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: makeP256Identity().privateKey)
        )

        try pair.handshake()

        XCTAssertFalse(pair.clientHandshakeSucceeded)
        XCTAssertFalse(pair.serverHandshakeSucceeded)
        self.assertHandshakeFailed(pair.serverErrors, with: "UNKNOWN_CERTIFICATE_TYPE")
    }

    func testClientPresentsRawPublicKey() throws {
        let client = makeP256Identity()
        let server = self.makeRawServer(accepting: [rpk], request: .required)

        let nioSSL = try self.handshake(
            client: self.makeClientConfiguration(rawPublicKeyIdentity: client.privateKey, trusting: server.certificate),
            with: server.peer
        )

        self.assertHandshakeSucceeded(nioSSL, server.peer)
        XCTAssertEqual(server.peer.negotiatedVersion, TLS1_3_VERSION)
        XCTAssertEqual(server.peer.peerCertificateType, TLSEXT_cert_type_rpk)
        XCTAssertEqual(server.peer.peerRawPublicKey, client.publicKey)
    }

    func testClientPresentsRawPublicKeyOverTLS12() throws {
        let client = makeP256Identity()
        let server = self.makeRawServer(accepting: [rpk], request: .required, maximumVersion: TLS1_2_VERSION)

        let nioSSL = try self.handshake(
            client: self.makeClientConfiguration(rawPublicKeyIdentity: client.privateKey, trusting: server.certificate),
            with: server.peer
        )

        self.assertHandshakeSucceeded(nioSSL, server.peer)
        XCTAssertEqual(server.peer.negotiatedVersion, TLS1_2_VERSION)
        XCTAssertEqual(server.peer.peerCertificateType, TLSEXT_cert_type_rpk)
        XCTAssertEqual(server.peer.peerRawPublicKey, client.publicKey)
    }

    func testDualClientOffersBothCertificateTypes() throws {
        let (clientCertificate, clientKey) = generateSelfSignedCert()
        let client = makeP256Identity()
        let cases: [(accepted: UInt8, type: CInt, rawPublicKey: NIOSSLPublicKey?)] = [
            (x509, TLSEXT_cert_type_x509, nil),
            (rpk, TLSEXT_cert_type_rpk, client.publicKey),
        ]

        for (accepted, type, rawPublicKey) in cases {
            let server = self.makeRawServer(accepting: [accepted], request: .required)
            var configuration = self.makeClientConfiguration(
                rawPublicKeyIdentity: client.privateKey,
                trusting: server.certificate
            )
            configuration.certificateChain = [.certificate(clientCertificate)]
            configuration.privateKey = .privateKey(clientKey)

            let nioSSL = try self.handshake(client: configuration, with: server.peer)

            self.assertHandshakeSucceeded(nioSSL, server.peer)
            XCTAssertEqual(server.peer.peerCertificateType, type)
            XCTAssertEqual(server.peer.peerRawPublicKey, rawPublicKey)
        }
    }

    func testRawPublicKeyOnlyClientFailsAgainstServerRequestingX509() throws {
        let server = self.makeRawServer(accepting: [x509], request: .optional)

        let nioSSL = try self.handshake(
            client: self.makeClientConfiguration(
                rawPublicKeyIdentity: makeP256Identity().privateKey,
                trusting: server.certificate
            ),
            with: server.peer
        )

        XCTAssertFalse(nioSSL.handshakeSucceeded)
        XCTAssertFalse(server.peer.isHandshakeComplete)
        let serverError = server.peer.handshakeError ?? ""
        XCTAssertTrue(serverError.contains("UNSUPPORTED_CERTIFICATE"), serverError)
    }

    func testSigningAlgorithmsApplyToRawPublicKey() throws {
        let server = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)

        configuration.signingSignatureAlgorithms = [.rsaPssRsaeSha256]
        let rejected = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))
        let failure = try self.handshake(server: configuration, with: rejected)
        XCTAssertFalse(rejected.isHandshakeComplete)
        self.assertHandshakeFailed(failure.errors, with: "NO_COMMON_SIGNATURE_ALGORITHMS")

        configuration.signingSignatureAlgorithms = [.ecdsaSecp256R1Sha256]
        let accepted = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))
        let success = try self.handshake(server: configuration, with: accepted)
        self.assertHandshakeSucceeded(success, accepted)
        XCTAssertEqual(accepted.peerRawPublicKey, server.publicKey)
    }

    func testCustomX509KeyDoesNotRestrictRawPublicKey() throws {
        let (rsaCertificate, rsaKey) = generateSelfSignedCert()
        let customKey = try RSAOnlyCustomKey(derBytes: rsaKey.derBytes)
        let rawPublicKey = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(rsaCertificate)],
            privateKey: .privateKey(NIOSSLPrivateKey(customPrivateKey: customKey))
        )
        configuration.rawPublicKeyIdentity = rawPublicKey.privateKey
        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))

        let nioSSL = try self.handshake(server: configuration, with: peer)

        self.assertHandshakeSucceeded(nioSSL, peer)
        XCTAssertEqual(peer.peerRawPublicKey, rawPublicKey.publicKey)
    }

    func testRawPublicKeyIdentityConfigurationErrors() {
        let customKey = TLSConfiguration.makeServerConfiguration(
            rawPublicKeyIdentity: NIOSSLPrivateKey(customPrivateKey: RSAOnlyCustomKey(derBytes: []))
        )
        var contextCallback = TLSConfiguration.makeServerConfiguration(
            rawPublicKeyIdentity: makeP256Identity().privateKey
        )
        contextCallback.sslContextCallback = { _, _ in }
        var configurations = [(customKey, "custom private key"), (contextCallback, "sslContextCallback")]
        for (_, privateKey, _) in makeIdentitiesThatCannotAuthenticateTLS() {
            configurations.append(
                (TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: privateKey), "must be an RSA")
            )
        }

        for (config, option) in configurations {
            XCTAssertThrowsError(try NIOSSLContext(configuration: config)) {
                XCTAssertEqual($0 as? NIOSSLExtraError, .invalidRawPublicKeyConfiguration)
                XCTAssertTrue(String(describing: $0).contains(option), String(describing: $0))
            }
        }
    }

    func testBestEffortEqualityIncludesRawPublicKeyIdentity() throws {
        let identity = makeP256Identity().privateKey
        let config = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: identity)
        let sameIdentity = TLSConfiguration.makeServerConfiguration(
            rawPublicKeyIdentity: try NIOSSLPrivateKey(bytes: identity.derBytes, format: .der)
        )
        XCTAssertTrue(config.bestEffortEquals(sameIdentity))
        XCTAssertEqual(self.bestEffortHashValue(config), self.bestEffortHashValue(sameIdentity))

        var differentIdentity = config
        differentIdentity.rawPublicKeyIdentity = makeP256Identity().privateKey
        var noIdentity = config
        noIdentity.rawPublicKeyIdentity = nil
        for different in [differentIdentity, noIdentity] {
            XCTAssertFalse(config.bestEffortEquals(different))
            XCTAssertNotEqual(self.bestEffortHashValue(config), self.bestEffortHashValue(different))
        }
    }
}

extension RawPublicKeyTests {
    /// What the NIOSSL side of a handshake against a `RawBoringSSLPeer` recorded.
    private typealias NIOSSLOutcome = (handshakeSucceeded: Bool, errors: [Error])

    /// Runs a NIOSSL server configured with `configuration` against the raw client `peer`.
    private func handshake(
        server configuration: TLSConfiguration,
        with peer: RawBoringSSLPeer
    ) throws -> NIOSSLOutcome {
        try self.handshake(NIOSSLServerHandler(context: NIOSSLContext(configuration: configuration)), with: peer)
    }

    /// Runs a NIOSSL client configured with `configuration` against the raw server `peer`.
    private func handshake(
        client configuration: TLSConfiguration,
        with peer: RawBoringSSLPeer
    ) throws -> NIOSSLOutcome {
        try self.handshake(
            NIOSSLClientHandler(context: NIOSSLContext(configuration: configuration), serverHostname: nil),
            with: peer
        )
    }

    private func handshake(_ handler: NIOSSLHandler, with peer: RawBoringSSLPeer) throws -> NIOSSLOutcome {
        let channel = EmbeddedChannel()
        let handshakeCompleted = HandshakeCompletedHandler()
        let errors = ErrorCatcher<Error>()
        defer {
            // The raw peer never answers NIOSSL's close_notify, so let NIOSSL's shutdown time out.
            channel.close(promise: nil)
            channel.embeddedEventLoop.advanceTime(by: .hours(1))
        }
        try channel.pipeline.syncOperations.addHandlers(handler, handshakeCompleted, errors)

        try channel.connect(to: SocketAddress(unixDomainSocketPath: "/tmp/whatever")).wait()
        try interactInMemory(channel: channel, peer: peer)

        return (handshakeCompleted.handshakeSucceeded, errors.errors)
    }

    private func assertHandshakeSucceeded(
        _ nioSSL: NIOSSLOutcome,
        _ peer: RawBoringSSLPeer,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertTrue(nioSSL.handshakeSucceeded, "NIOSSL: \(nioSSL.errors)", file: file, line: line)
        XCTAssertTrue(peer.isHandshakeComplete, "peer: \(peer.handshakeError ?? "incomplete")", file: file, line: line)
    }

    /// Asserts that `errors` is a single failed handshake whose BoringSSL errors mention `reason`.
    private func assertHandshakeFailed(
        _ errors: [Error],
        with reason: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard errors.count == 1, case .some(.handshakeFailed(.sslError(let errorStack))) = errors[0] as? NIOSSLError
        else {
            XCTFail("expected one handshake failure, got \(errors)", file: file, line: line)
            return
        }
        XCTAssertTrue("\(errorStack)".contains(reason), "\(errorStack)", file: file, line: line)
    }

    /// A server with an RSA certificate and a P-256 raw public key.
    private func makeDualServer() -> (
        configuration: TLSConfiguration, certificate: NIOSSLCertificate, rawPublicKey: NIOSSLPublicKey
    ) {
        let (certificate, key) = generateSelfSignedCert()
        let rawPublicKey = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(certificate)],
            privateKey: .privateKey(key)
        )
        configuration.rawPublicKeyIdentity = rawPublicKey.privateKey
        return (configuration, certificate, rawPublicKey.publicKey)
    }

    /// A raw server with an RSA certificate that asks for a client certificate of the `accepting` types.
    private func makeRawServer(
        accepting acceptedPeerCertTypes: [UInt8],
        request clientCertificateRequest: RawBoringSSLPeer.ClientCertificateRequest,
        maximumVersion: CInt = TLS1_3_VERSION
    ) -> (peer: RawBoringSSLPeer, certificate: NIOSSLCertificate) {
        let (certificate, key) = generateSelfSignedCert()
        let peer = RawBoringSSLPeer(
            .init(
                isServer: true,
                maximumVersion: maximumVersion,
                acceptedPeerCertTypes: acceptedPeerCertTypes,
                certificateChain: [certificate],
                privateKey: key,
                clientCertificateRequest: clientCertificateRequest
            )
        )
        return (peer, certificate)
    }

    /// A client that presents `rawPublicKeyIdentity` and trusts `serverCertificate`.
    private func makeClientConfiguration(
        rawPublicKeyIdentity: NIOSSLPrivateKey,
        trusting serverCertificate: NIOSSLCertificate
    ) -> TLSConfiguration {
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.rawPublicKeyIdentity = rawPublicKeyIdentity
        configuration.trustRoots = .certificates([serverCertificate])
        configuration.certificateVerification = .noHostnameVerification
        return configuration
    }

    private func bestEffortHashValue(_ configuration: TLSConfiguration) -> Int {
        var hasher = Hasher()
        configuration.bestEffortHash(into: &hasher)
        return hasher.finalize()
    }
}
