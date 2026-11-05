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
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOPosix
import NIOTLS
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
        self.assertHandshakeSucceeded(pair)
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

    func testClientAcceptsPinnedServerKey() throws {
        let server = makeP256Identity()
        var clientConfiguration = self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey)
        // A raw public key comes without a certificate, so hostname validation would fail with
        // noCertificateToValidate if it ran.
        clientConfiguration.certificateVerification = .fullVerification
        let pair = try InMemoryTLSPair(
            clientConfiguration: clientConfiguration,
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        )

        try pair.handshake()

        self.assertHandshakeSucceeded(pair)
    }

    func testClientAcceptsPinnedRSAServerKey() throws {
        let server = makeRSAIdentity()
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey),
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        )

        try pair.handshake()

        self.assertHandshakeSucceeded(pair)
    }

    func testClientAcceptsAnyPinnedKey() throws {
        let server = makeP256Identity()
        let otherPin = makeP256Identity().publicKey
        var clientConfiguration = self.makeRawPublicKeyClientConfiguration(pinning: otherPin)
        // Several pins allow key rotation, so the peer's key doesn't have to be the first.
        clientConfiguration.trustedRawPublicKeys?.append(server.publicKey)
        let pair = try InMemoryTLSPair(
            clientConfiguration: clientConfiguration,
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        )

        try pair.handshake()

        self.assertHandshakeSucceeded(pair)
        // The key the server authenticated with, not just the first pin.
        XCTAssertEqual(pair.clientHandler.peerAuthenticatedRawPublicKey, server.publicKey)
        XCTAssertNotEqual(pair.clientHandler.peerAuthenticatedRawPublicKey, otherPin)
    }

    func testClientRejectsUnpinnedServerKey() throws {
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: makeP256Identity().publicKey),
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: makeP256Identity().privateKey)
        )

        try pair.handshake()

        XCTAssertFalse(pair.clientHandshakeSucceeded)
        self.assertHandshakeFailed(pair.clientErrors, with: "CERTIFICATE_VERIFY_FAILED")
    }

    func testRawPublicKeyClientRejectsX509Server() throws {
        let (certificate, key) = generateSelfSignedCert()
        // Even the server's own key isn't accepted inside a certificate.
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: try certificate.extractPublicKey()),
            serverConfiguration: .makeServerConfiguration(
                certificateChain: [.certificate(certificate)],
                privateKey: .privateKey(key)
            )
        )

        try pair.handshake()

        // The server has no raw public key to offer.
        XCTAssertFalse(pair.clientHandshakeSucceeded)
        XCTAssertFalse(pair.serverHandshakeSucceeded)
        self.assertHandshakeFailed(pair.serverErrors, with: "UNKNOWN_CERTIFICATE_TYPE")
    }

    func testMutualRawPublicKeyAuthentication() throws {
        let server = makeP256Identity()
        let client = makeP256Identity()
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(
                pinning: server.publicKey,
                identity: client.privateKey
            ),
            serverConfiguration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: client.publicKey
            )
        )

        try pair.handshake()

        self.assertHandshakeSucceeded(pair)
    }

    func testServerRejectsUnpinnedClientKey() throws {
        let server = makeP256Identity()
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(
                pinning: server.publicKey,
                identity: makeP256Identity().privateKey
            ),
            serverConfiguration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: makeP256Identity().publicKey
            )
        )

        try pair.handshake()

        // In TLS 1.3 the client completes its handshake before the server checks the client's key.
        XCTAssertFalse(pair.serverHandshakeSucceeded)
        self.assertHandshakeFailed(pair.serverErrors, with: "CERTIFICATE_VERIFY_FAILED")
    }

    func testServerRequiresClientKey() throws {
        let server = makeP256Identity()
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey),
            serverConfiguration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: makeP256Identity().publicKey
            )
        )

        try pair.handshake()

        XCTAssertFalse(pair.serverHandshakeSucceeded)
        self.assertHandshakeFailed(pair.serverErrors, with: "UNSUPPORTED_CERTIFICATE")
    }

    func testServerRejectsClientThatNegotiatesRawPublicKeyButSendsNone() throws {
        let client = RawBoringSSLPeer(
            .init(isServer: false, acceptedPeerCertTypes: [rpk], offersRawPublicKeyWithoutHavingOne: true)
        )

        let nioSSL = try self.handshake(
            server: self.makeRawPublicKeyServerConfiguration(
                identity: makeP256Identity().privateKey,
                pinning: makeP256Identity().publicKey
            ),
            with: client
        )

        // BoringSSL doesn't call the verify callback for an empty Certificate message, so only
        // `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` stops this client.
        XCTAssertFalse(nioSSL.handshakeSucceeded)
        self.assertHandshakeFailed(nioSSL.errors, with: "PEER_DID_NOT_RETURN_A_CERTIFICATE")
    }

    func testRawPublicKeyModeRejectsTLS12Peer() throws {
        let server = makeP256Identity()
        var serverConfiguration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        serverConfiguration.minimumTLSVersion = .tlsv12
        serverConfiguration.maximumTLSVersion = .tlsv12
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey),
            serverConfiguration: serverConfiguration
        )

        try pair.handshake()

        XCTAssertFalse(pair.clientHandshakeSucceeded)
        XCTAssertFalse(pair.serverHandshakeSucceeded)
        // Version negotiation fails.
        self.assertHandshakeFailed(pair.serverErrors, with: "UNSUPPORTED_PROTOCOL")
    }

    func testForgedSignatureFailsHandshake() throws {
        let victim = makeP256Identity()
        let attacker = RawBoringSSLPeer(.init(isServer: true, forgedRawPublicKey: victim.publicKey))

        let nioSSL = try self.handshake(
            client: self.makeRawPublicKeyClientConfiguration(pinning: victim.publicKey),
            with: attacker
        )

        // The pinned key passes the pin check, so the handshake fails on the signature.
        XCTAssertFalse(nioSSL.handshakeSucceeded)
        self.assertHandshakeFailed(nioSSL.errors, with: "BAD_SIGNATURE")
    }

    func testPreSharedKeysCannotBypassClientPinning() throws {
        var clientConfiguration = self.makeRawPublicKeyClientConfiguration(pinning: makeP256Identity().publicKey)
        clientConfiguration.pskClientProvider = Self.pskClientProvider
        var serverConfiguration = TLSConfiguration.makeServerConfiguration(
            rawPublicKeyIdentity: makeP256Identity().privateKey
        )
        serverConfiguration.pskServerProvider = Self.pskServerProvider
        let pair = try InMemoryTLSPair(
            clientConfiguration: clientConfiguration,
            serverConfiguration: serverConfiguration
        )

        try pair.handshake()

        // The pin check ran: NIOSSL only uses pre-shared keys in TLS 1.2.
        XCTAssertFalse(pair.clientHandshakeSucceeded)
        self.assertHandshakeFailed(pair.clientErrors, with: "CERTIFICATE_VERIFY_FAILED")
    }

    func testPreSharedKeysCannotBypassServerPinning() throws {
        let server = makeP256Identity()
        var clientConfiguration = self.makeRawPublicKeyClientConfiguration(
            pinning: server.publicKey,
            identity: makeP256Identity().privateKey
        )
        clientConfiguration.pskClientProvider = Self.pskClientProvider
        var serverConfiguration = self.makeRawPublicKeyServerConfiguration(
            identity: server.privateKey,
            pinning: makeP256Identity().publicKey
        )
        serverConfiguration.pskServerProvider = Self.pskServerProvider
        let pair = try InMemoryTLSPair(
            clientConfiguration: clientConfiguration,
            serverConfiguration: serverConfiguration
        )

        try pair.handshake()

        XCTAssertFalse(pair.serverHandshakeSucceeded)
        self.assertHandshakeFailed(pair.serverErrors, with: "CERTIFICATE_VERIFY_FAILED")
    }

    func testRawPublicKeyModeConfigurationErrors() {
        let pin = makeP256Identity().publicKey
        var emptyPins = self.makeRawPublicKeyClientConfiguration(pinning: pin)
        emptyPins.trustedRawPublicKeys = []
        var minimumTLS12 = self.makeRawPublicKeyClientConfiguration(pinning: pin)
        minimumTLS12.minimumTLSVersion = .tlsv12
        var maximumTLS12 = self.makeRawPublicKeyClientConfiguration(pinning: pin)
        maximumTLS12.maximumTLSVersion = .tlsv12
        var noVerification = self.makeRawPublicKeyClientConfiguration(pinning: pin)
        noVerification.certificateVerification = .none
        var optionalVerification = self.makeRawPublicKeyClientConfiguration(pinning: pin)
        optionalVerification.certificateVerification = .optionalVerification
        var cases = [
            (emptyPins, "trustedRawPublicKeys is empty"),
            (minimumTLS12, "minimumTLSVersion"),
            (maximumTLS12, "maximumTLSVersion"),
            (noVerification, "certificateVerification"),
            (optionalVerification, "certificateVerification"),
        ]
        for (_, _, unusablePin) in makeIdentitiesThatCannotAuthenticateTLS() {
            var unusablePinAmongOthers = self.makeRawPublicKeyClientConfiguration(pinning: pin)
            unusablePinAmongOthers.trustedRawPublicKeys = [pin, unusablePin]
            cases.append((unusablePinAmongOthers, "may only contain RSA"))
        }

        for (config, option) in cases {
            XCTAssertThrowsError(try NIOSSLContext(configuration: config)) {
                XCTAssertEqual($0 as? NIOSSLExtraError, .invalidRawPublicKeyConfiguration)
                XCTAssertTrue(String(describing: $0).contains(option), String(describing: $0))
            }
        }
    }

    func testClientTLSProviderRejectsCustomVerificationCallbacks() throws {
        let context = try NIOSSLContext(
            configuration: self.makeRawPublicKeyClientConfiguration(pinning: makeP256Identity().publicKey)
        )
        let providers: [(String, () throws -> NIOSSLClientTLSProvider<ClientBootstrap>)] = [
            (
                "customVerificationCallback",
                {
                    try NIOSSLClientTLSProvider(context: context, serverHostname: nil) { _, promise in
                        promise.succeed(.certificateVerified)
                    }
                }
            ),
            (
                "customVerificationCallbackWithMetadata",
                {
                    try NIOSSLClientTLSProvider(
                        context: context,
                        serverHostname: nil,
                        customVerificationCallbackWithMetadata: { _, promise in
                            promise.succeed(.certificateVerified(VerificationMetadata(nil)))
                        }
                    )
                }
            ),
        ]

        for (description, makeProvider) in providers {
            XCTAssertThrowsError(try makeProvider(), description) {
                XCTAssertEqual($0 as? NIOSSLExtraError, .invalidRawPublicKeyConfiguration, description)
            }
        }
        // Without a callback, the provider is fine.
        XCTAssertNoThrow(try NIOSSLClientTLSProvider<ClientBootstrap>(context: context, serverHostname: nil))
    }

    func testClientHandlerRejectsCustomVerificationCallbacks() throws {
        let context = try NIOSSLContext(
            configuration: self.makeRawPublicKeyClientConfiguration(pinning: makeP256Identity().publicKey)
        )
        let callback: NIOSSLCustomVerificationCallback = { _, promise in promise.succeed(.certificateVerified) }
        let callbackWithMetadata: NIOSSLCustomVerificationCallbackWithMetadata = { _, promise in
            promise.succeed(.certificateVerified(VerificationMetadata(nil)))
        }
        let handlers: [(String, () throws -> NIOSSLClientHandler)] = [
            (
                "customVerificationCallback",
                { try NIOSSLClientHandler(context: context, serverHostname: nil, customVerificationCallback: callback) }
            ),
            (
                "customVerificationCallbackWithMetadata",
                {
                    try NIOSSLClientHandler(
                        context: context,
                        serverHostname: nil,
                        customVerificationCallbackWithMetadata: callbackWithMetadata
                    )
                }
            ),
            (
                "customVerificationCallback and configuration",
                {
                    try NIOSSLClientHandler(
                        context: context,
                        serverHostname: nil,
                        customVerificationCallback: callback,
                        configuration: .init()
                    )
                }
            ),
            (
                "configuration and customVerificationCallbackWithMetadata",
                {
                    try NIOSSLClientHandler(
                        context: context,
                        serverHostname: nil,
                        configuration: .init(),
                        customVerificationCallbackWithMetadata: callbackWithMetadata
                    )
                }
            ),
            (
                "additionalPeerCertificateVerificationCallback",
                {
                    try NIOSSLClientHandler._makeSSLClientHandler(
                        context: context,
                        serverHostname: nil,
                        additionalPeerCertificateVerificationCallback: { _, channel in
                            channel.eventLoop.makeSucceededVoidFuture()
                        }
                    )
                }
            ),
        ]

        for (description, makeHandler) in handlers {
            XCTAssertThrowsError(try makeHandler(), description) {
                XCTAssertEqual($0 as? NIOSSLExtraError, .invalidRawPublicKeyConfiguration, description)
            }
        }
        // Without a callback, the handler is fine.
        XCTAssertNoThrow(try NIOSSLClientHandler(context: context, serverHostname: nil))
    }

    @available(*, deprecated, message: "Testing deprecated API surface")
    func testDeprecatedHandlersRejectVerificationCallbacks() throws {
        let pin = makeP256Identity().publicKey
        let clientContext = try NIOSSLContext(configuration: self.makeRawPublicKeyClientConfiguration(pinning: pin))
        let serverContext = try NIOSSLContext(
            configuration: self.makeRawPublicKeyServerConfiguration(
                identity: makeP256Identity().privateKey,
                pinning: pin
            )
        )
        let callback: NIOSSLVerificationCallback = { result, _ in result }

        XCTAssertThrowsError(
            try NIOSSLClientHandler(context: clientContext, serverHostname: nil, verificationCallback: callback)
        ) {
            XCTAssertEqual($0 as? NIOSSLExtraError, .invalidRawPublicKeyConfiguration)
        }
        XCTAssertThrowsError(try NIOSSLServerHandler(context: serverContext, verificationCallback: callback)) {
            XCTAssertEqual($0 as? NIOSSLExtraError, .invalidRawPublicKeyConfiguration)
        }
    }

    func testRawPublicKeyModeIgnoresTrustRoots() throws {
        let server = makeP256Identity()
        var clientConfiguration = self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey)
        // Loading either would throw.
        clientConfiguration.trustRoots = .file("/nonexistent/roots.pem")
        clientConfiguration.additionalTrustRoots = [.file("/nonexistent/extra.pem")]
        let pair = try InMemoryTLSPair(
            clientConfiguration: clientConfiguration,
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        )

        try pair.handshake()

        self.assertHandshakeSucceeded(pair)
    }

    func testRawPublicKeyModeUsesRequiredVerifyMode() throws {
        let server = makeP256Identity()
        var noHostnameVerification = self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey)
        noHostnameVerification.certificateVerification = .noHostnameVerification
        let configurations = [
            self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey),
            noHostnameVerification,
            self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: makeP256Identity().publicKey
            ),
        ]

        for configuration in configurations {
            let context = try NIOSSLContext(configuration: configuration)
            let connection = try XCTUnwrap(context.createConnection())
            XCTAssertEqual(connection._testOnly_verifyMode, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
        }
    }

    #if canImport(Darwin)
    func testSecurityFrameworkCallbackIsNotInstalledInRawPublicKeyMode() throws {
        var configuration = self.makeRawPublicKeyClientConfiguration(pinning: makeP256Identity().publicKey)
        configuration.trustRoots = .default
        let context = try NIOSSLContext(configuration: configuration)

        XCTAssertNil(try XCTUnwrap(context.createConnection()).customVerificationManager)
    }
    #endif

    func testBestEffortEqualityIncludesTrustedRawPublicKeys() throws {
        let pin = makeP256Identity().publicKey
        let config = self.makeRawPublicKeyClientConfiguration(pinning: pin)
        let samePin = try NIOSSLPublicKey(
            bytes: Array(pemEncode(pin.toSPKIBytes(), label: "PUBLIC KEY").utf8),
            format: .pem
        )
        let samePins = self.makeRawPublicKeyClientConfiguration(pinning: samePin)
        XCTAssertTrue(config.bestEffortEquals(samePins))
        XCTAssertEqual(self.bestEffortHashValue(config), self.bestEffortHashValue(samePins))

        var differentPin = config
        differentPin.trustedRawPublicKeys = [makeP256Identity().publicKey]
        var additionalPin = config
        additionalPin.trustedRawPublicKeys?.append(makeP256Identity().publicKey)
        var noPins = config
        noPins.trustedRawPublicKeys = nil
        for different in [differentPin, additionalPin, noPins] {
            XCTAssertFalse(config.bestEffortEquals(different))
            XCTAssertNotEqual(self.bestEffortHashValue(config), self.bestEffortHashValue(different))
        }
    }

    func testConcurrentHandshakesShareOneContext() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 4)
        defer {
            XCTAssertNoThrow(try group.syncShutdownGracefully())
        }
        let server = makeP256Identity()
        let client = makeP256Identity()
        let serverContext = try NIOSSLContext(
            configuration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: client.publicKey
            )
        )
        let clientContext = try NIOSSLContext(
            configuration: self.makeRawPublicKeyClientConfiguration(
                pinning: server.publicKey,
                identity: client.privateKey
            )
        )
        let connectionCount = 32
        var handshakes: [EventLoopPromise<Void>] = []
        var clientChannels: [Channel] = []
        defer {
            // A failed handshake has closed its channel already, and the group shutdown waits for the rest.
            for channel in clientChannels {
                channel.close(promise: nil)
            }
            // A failed test can leave handshakes pending, and NIO traps on promises that are never completed.
            // Completing one again has no effect.
            for handshake in handshakes {
                handshake.fail(ChannelError.ioOnClosedChannel)
            }
        }

        let serverHandshakes = group.next().makePromise(of: Void.self)
        handshakes.append(serverHandshakes)
        let serverHandshakeCount = NIOLockedValueBox(0)
        let serverChannel = try serverTLSChannel(
            context: serverContext,
            handlers: [
                HandshakeCountingHandler(
                    count: serverHandshakeCount,
                    target: connectionCount,
                    reached: serverHandshakes
                )
            ],
            group: group
        )
        defer {
            XCTAssertNoThrow(try serverChannel.close().wait())
        }

        for _ in 0..<connectionCount {
            let handshake = group.next().makePromise(of: Void.self)
            handshakes.append(handshake)
            clientChannels.append(
                try clientTLSChannel(
                    context: clientContext,
                    preHandlers: [],
                    postHandlers: [WaitForHandshakeHandler(handshakeResultPromise: handshake)],
                    group: group,
                    connectingTo: serverChannel.localAddress!
                )
            )
        }

        let allHandshakes = EventLoopFuture.andAllSucceed(handshakes.map(\.futureResult), on: group.next())
        XCTAssertNoThrow(try allHandshakes.timeout(after: .seconds(10)).wait())
    }

    func testPeerAuthenticatedRawPublicKeyAfterSuccessfulHandshake() throws {
        let (pair, serverKey, clientKey) = try self.makeMutualRawPublicKeyPair()

        try pair.handshake()

        self.assertHandshakeSucceeded(pair)
        XCTAssertEqual(pair.clientHandler.peerAuthenticatedRawPublicKey, serverKey)
        XCTAssertEqual(pair.serverHandler.peerAuthenticatedRawPublicKey, clientKey)
        XCTAssertEqual(try pair.client.nioSSL_peerAuthenticatedRawPublicKey().wait(), serverKey)
        XCTAssertEqual(try pair.server.nioSSL_peerAuthenticatedRawPublicKey().wait(), clientKey)
        XCTAssertEqual(try pair.client.pipeline.syncOperations.nioSSL_peerAuthenticatedRawPublicKey(), serverKey)
        XCTAssertEqual(try pair.server.pipeline.syncOperations.nioSSL_peerAuthenticatedRawPublicKey(), clientKey)
    }

    func testPeerAuthenticatedRawPublicKeyInHandshakeCompletedEvent() throws {
        let (pair, serverKey, clientKey) = try self.makeMutualRawPublicKeyPair()

        try pair.handshake()

        // The gate must already be open when the event fires.
        self.assertHandshakeSucceeded(pair)
        XCTAssertEqual(try XCTUnwrap(pair.clientRecorder.atHandshakeCompleted).get(), serverKey)
        XCTAssertEqual(try XCTUnwrap(pair.serverRecorder.atHandshakeCompleted).get(), clientKey)
    }

    func testPeerAuthenticatedRawPublicKeyIsNilBeforeHandshake() throws {
        let (pair, _, _) = try self.makeMutualRawPublicKeyPair()

        XCTAssertNil(pair.clientHandler.peerAuthenticatedRawPublicKey)
        XCTAssertNil(pair.serverHandler.peerAuthenticatedRawPublicKey)
        XCTAssertNil(try pair.client.nioSSL_peerAuthenticatedRawPublicKey().wait())
        XCTAssertNil(try pair.server.pipeline.syncOperations.nioSSL_peerAuthenticatedRawPublicKey())
    }

    func testPeerAuthenticatedRawPublicKeyIsNilForX509Peer() throws {
        let server = self.makeDualServer()
        var clientConfiguration = TLSConfiguration.makeClientConfiguration()
        clientConfiguration.trustRoots = .certificates([server.certificate])
        clientConfiguration.certificateVerification = .noHostnameVerification
        let pair = try InMemoryTLSPair(
            clientConfiguration: clientConfiguration,
            serverConfiguration: server.configuration
        )

        try pair.handshake()

        // The handshake succeeded with the certificate, so the missing key isn't for lack of a handshake.
        self.assertHandshakeSucceeded(pair)
        XCTAssertEqual(pair.clientHandler.peerCertificate, server.certificate)
        XCTAssertNil(pair.clientHandler.peerAuthenticatedRawPublicKey)
        XCTAssertNil(try XCTUnwrap(pair.clientRecorder.atHandshakeCompleted).get())
        XCTAssertNil(pair.serverHandler.peerAuthenticatedRawPublicKey)
    }

    func testPeerAuthenticatedRawPublicKeyIsNilAfterForgedSignature() throws {
        let victim = makeP256Identity()

        // A server that presents the victim's pinned key without the private key to sign with.
        let attackerServer = RawBoringSSLPeer(.init(isServer: true, forgedRawPublicKey: victim.publicKey))
        let client = try NIOSSLClientHandler(
            context: NIOSSLContext(configuration: self.makeRawPublicKeyClientConfiguration(pinning: victim.publicKey)),
            serverHostname: nil
        )

        let clientOutcome = try self.handshake(client, with: attackerServer)

        // BoringSSL's session holds the victim's key, which passed the pin check. The signature didn't.
        XCTAssertFalse(clientOutcome.handshakeSucceeded)
        self.assertHandshakeFailed(clientOutcome.errors, with: "BAD_SIGNATURE")
        XCTAssertNil(client.peerAuthenticatedRawPublicKey)
        XCTAssertNil(try XCTUnwrap(clientOutcome.recorder.atChannelInactive).get())

        // The same from the server's side: a client that forges the victim's key mustn't pass for the victim.
        let attackerClient = RawBoringSSLPeer(
            .init(isServer: false, acceptedPeerCertTypes: [rpk], forgedRawPublicKey: victim.publicKey)
        )
        let server = try NIOSSLServerHandler(
            context: NIOSSLContext(
                configuration: self.makeRawPublicKeyServerConfiguration(
                    identity: makeP256Identity().privateKey,
                    pinning: victim.publicKey
                )
            )
        )

        let serverOutcome = try self.handshake(server, with: attackerClient)

        XCTAssertFalse(serverOutcome.handshakeSucceeded)
        self.assertHandshakeFailed(serverOutcome.errors, with: "BAD_SIGNATURE")
        XCTAssertNil(server.peerAuthenticatedRawPublicKey)
        XCTAssertNil(try XCTUnwrap(serverOutcome.recorder.atChannelInactive).get())
    }

    func testPeerAuthenticatedRawPublicKeyIsNilAfterRejectedKey() throws {
        // A server that rejects the client's key. Its session holds that key all the same.
        let server = makeP256Identity()
        let serverRejects = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(
                pinning: server.publicKey,
                identity: makeP256Identity().privateKey
            ),
            serverConfiguration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: makeP256Identity().publicKey
            )
        )

        try serverRejects.handshake()

        XCTAssertFalse(serverRejects.serverHandshakeSucceeded)
        self.assertHandshakeFailed(serverRejects.serverErrors, with: "CERTIFICATE_VERIFY_FAILED")
        XCTAssertNil(serverRejects.serverHandler.peerAuthenticatedRawPublicKey)
        XCTAssertNil(try XCTUnwrap(serverRejects.serverRecorder.atChannelInactive).get())
        // In TLS 1.3 the client completed its handshake before the server rejected it, having authenticated the server.
        XCTAssertEqual(serverRejects.clientHandler.peerAuthenticatedRawPublicKey, server.publicKey)

        // A client that rejects the server's key.
        let clientRejects = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: makeP256Identity().publicKey),
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: makeP256Identity().privateKey)
        )

        try clientRejects.handshake()

        XCTAssertFalse(clientRejects.clientHandshakeSucceeded)
        self.assertHandshakeFailed(clientRejects.clientErrors, with: "CERTIFICATE_VERIFY_FAILED")
        XCTAssertNil(clientRejects.clientHandler.peerAuthenticatedRawPublicKey)
        XCTAssertNil(try XCTUnwrap(clientRejects.clientRecorder.atChannelInactive).get())
    }

    func testPeerAuthenticatedRawPublicKeyRemainsAvailableAfterClose() throws {
        let server = makeP256Identity()
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(pinning: server.publicKey),
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        )
        try pair.handshake()
        self.assertHandshakeSucceeded(pair)

        pair.client.close(promise: nil)
        // The server never answers the close_notify, so let NIOSSL's shutdown time out.
        pair.client.embeddedEventLoop.advanceTime(by: .hours(1))
        _ = try pair.client.finish(acceptAlreadyClosed: true)

        XCTAssertEqual(try XCTUnwrap(pair.clientRecorder.atChannelInactive).get(), server.publicKey)
        // By now the handler has left the pipeline, and its connection is closed.
        XCTAssertNil(pair.clientHandler.channel)
        XCTAssertEqual(pair.clientHandler.peerAuthenticatedRawPublicKey, server.publicKey)
    }

    func testPeerAuthenticatedRawPublicKeyAfterResumption() throws {
        let client = makeP256Identity()
        let serverContext = try NIOSSLContext(
            configuration: self.makeRawPublicKeyServerConfiguration(
                identity: makeP256Identity().privateKey,
                pinning: client.publicKey
            )
        )
        let session = try self.establishSession(with: serverContext, presenting: client.privateKey)

        // A client that holds the session but not the private key, so it can't sign.
        let resumingClient = RawBoringSSLPeer(
            .init(isServer: false, acceptedPeerCertTypes: [rpk], sessionToResume: session)
        )
        let server = NIOSSLServerHandler(context: serverContext)
        let outcome = try self.handshake(server, with: resumingClient)

        self.assertHandshakeSucceeded(outcome, resumingClient)
        XCTAssertTrue(resumingClient.isSessionReused)
        // The key the client authenticated with when it established the session.
        XCTAssertEqual(server.peerAuthenticatedRawPublicKey, client.publicKey)
        XCTAssertEqual(try XCTUnwrap(outcome.recorder.atHandshakeCompleted).get(), client.publicKey)
    }

    func testNewContextDoesNotResumeSessionsOfTheOldOne() throws {
        let server = makeP256Identity()
        let client = makeP256Identity()
        let oldContext = try NIOSSLContext(
            configuration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: client.publicKey
            )
        )
        let session = try self.establishSession(with: oldContext, presenting: client.privateKey)

        // Dropping the client's pin takes a new context.
        let newContext = try NIOSSLContext(
            configuration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: makeP256Identity().publicKey
            )
        )
        let resumingClient = RawBoringSSLPeer(
            .init(isServer: false, acceptedPeerCertTypes: [rpk], sessionToResume: session)
        )
        let newServer = NIOSSLServerHandler(context: newContext)
        let outcome = try self.handshake(newServer, with: resumingClient)

        // The new context can't decrypt the old ticket, so the client would have to authenticate anew.
        XCTAssertFalse(resumingClient.isSessionReused)
        XCTAssertFalse(outcome.handshakeSucceeded)
        XCTAssertNil(newServer.peerAuthenticatedRawPublicKey)
    }
}

extension RawPublicKeyTests {
    /// What the NIOSSL side of a handshake against a `RawBoringSSLPeer` recorded.
    private typealias NIOSSLOutcome = (
        handshakeSucceeded: Bool, errors: [Error], recorder: PeerAuthenticatedRawPublicKeyRecorder
    )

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

    /// Runs `handler` against `peer`. If `writeAfterHandshake` is set, `handler` then writes it to `peer`.
    private func handshake(
        _ handler: NIOSSLHandler,
        with peer: RawBoringSSLPeer,
        writeAfterHandshake: String? = nil
    ) throws -> NIOSSLOutcome {
        let channel = EmbeddedChannel()
        let handshakeCompleted = HandshakeCompletedHandler()
        let errors = ErrorCatcher<Error>()
        let recorder = PeerAuthenticatedRawPublicKeyRecorder()
        defer {
            // The raw peer never answers NIOSSL's close_notify, so let NIOSSL's shutdown time out.
            channel.close(promise: nil)
            channel.embeddedEventLoop.advanceTime(by: .hours(1))
        }
        try channel.pipeline.syncOperations.addHandlers(handler, handshakeCompleted, errors, recorder)

        try channel.connect(to: SocketAddress(unixDomainSocketPath: "/tmp/whatever")).wait()
        try interactInMemory(channel: channel, peer: peer)
        if let writeAfterHandshake {
            channel.writeAndFlush(channel.allocator.buffer(string: writeAfterHandshake), promise: nil)
            try interactInMemory(channel: channel, peer: peer)
        }

        return (handshakeCompleted.handshakeSucceeded, errors.errors, recorder)
    }

    /// Runs a full handshake of a raw client that presents `identity` against a NIOSSL server using `context`, and
    /// returns a session that the server issued.
    private func establishSession(
        with context: NIOSSLContext,
        presenting identity: NIOSSLPrivateKey,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> RawBoringSSLSession {
        let client = RawBoringSSLPeer(
            .init(isServer: false, acceptedPeerCertTypes: [rpk], rawPublicKeyIdentity: identity, collectsSessions: true)
        )
        // BoringSSL holds a server's session tickets back until the server writes.
        let outcome = try self.handshake(NIOSSLServerHandler(context: context), with: client, writeAfterHandshake: "hi")
        self.assertHandshakeSucceeded(outcome, client, file: file, line: line)
        XCTAssertFalse(client.isSessionReused, file: file, line: line)
        return try XCTUnwrap(client.receivedSessions.first, "NIOSSL issued no session", file: file, line: line)
    }

    private func assertHandshakeSucceeded(
        _ nioSSL: NIOSSLOutcome,
        _ peer: RawBoringSSLPeer,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertTrue(nioSSL.handshakeSucceeded, "NIOSSL: \(nioSSL.errors)", file: file, line: line)
        XCTAssertTrue(nioSSL.errors.isEmpty, "NIOSSL: \(nioSSL.errors)", file: file, line: line)
        XCTAssertTrue(peer.isHandshakeComplete, "peer: \(peer.handshakeError ?? "incomplete")", file: file, line: line)
    }

    /// Asserts that both sides of `pair` completed the handshake, and that neither caught an error.
    private func assertHandshakeSucceeded(
        _ pair: InMemoryTLSPair,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertTrue(pair.clientHandshakeSucceeded, "client: \(pair.clientErrors)", file: file, line: line)
        XCTAssertTrue(pair.clientErrors.isEmpty, "client: \(pair.clientErrors)", file: file, line: line)
        XCTAssertTrue(pair.serverHandshakeSucceeded, "server: \(pair.serverErrors)", file: file, line: line)
        XCTAssertTrue(pair.serverErrors.isEmpty, "server: \(pair.serverErrors)", file: file, line: line)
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

    /// A client in raw public key mode that only accepts `pin` from the server, and presents `identity` if set.
    private func makeRawPublicKeyClientConfiguration(
        pinning pin: NIOSSLPublicKey,
        identity: NIOSSLPrivateKey? = nil
    ) -> TLSConfiguration {
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.minimumTLSVersion = .tlsv13
        configuration.trustedRawPublicKeys = [pin]
        configuration.rawPublicKeyIdentity = identity
        return configuration
    }

    /// A raw public key server that presents `identity` and requires a client key, which must be `pin`.
    private func makeRawPublicKeyServerConfiguration(
        identity: NIOSSLPrivateKey,
        pinning pin: NIOSSLPublicKey
    ) -> TLSConfiguration {
        var configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: identity)
        configuration.trustedRawPublicKeys = [pin]
        configuration.certificateVerification = .noHostnameVerification
        return configuration
    }

    /// A client and a server that each pin the other's raw public key, and the two public keys.
    private func makeMutualRawPublicKeyPair() throws -> (
        pair: InMemoryTLSPair, serverKey: NIOSSLPublicKey, clientKey: NIOSSLPublicKey
    ) {
        let server = makeP256Identity()
        let client = makeP256Identity()
        let pair = try InMemoryTLSPair(
            clientConfiguration: self.makeRawPublicKeyClientConfiguration(
                pinning: server.publicKey,
                identity: client.privateKey
            ),
            serverConfiguration: self.makeRawPublicKeyServerConfiguration(
                identity: server.privateKey,
                pinning: client.publicKey
            )
        )
        return (pair, server.publicKey, client.publicKey)
    }

    /// Pre-shared keys that would let both sides agree on a key without any certificate.
    private static let pskClientProvider: NIOPSKClientIdentityProvider = { _ in
        PSKClientIdentityResponse(key: NIOSSLSecureBytes("hello".utf8), identity: "world")
    }
    private static let pskServerProvider: NIOPSKServerIdentityProvider = { _ in
        PSKServerIdentityResponse(key: NIOSSLSecureBytes("hello".utf8))
    }

    private func bestEffortHashValue(_ configuration: TLSConfiguration) -> Int {
        var hasher = Hasher()
        configuration.bestEffortHash(into: &hasher)
        return hasher.finalize()
    }
}

/// Adds each handshake that completes on its channel to `count`, and succeeds `reached` once `count` hits `target`.
///
/// `serverTLSChannel` creates an instance for every child channel. The instances share `count` and `reached`, so
/// together they count the handshakes of all connections.
private final class HandshakeCountingHandler: ChannelInboundHandler {
    typealias InboundIn = Any

    private let count: NIOLockedValueBox<Int>
    private let target: Int
    private let reached: EventLoopPromise<Void>

    init(count: NIOLockedValueBox<Int>, target: Int, reached: EventLoopPromise<Void>) {
        self.count = count
        self.target = target
        self.reached = reached
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? TLSUserEvent, case .handshakeCompleted = event {
            let count = self.count.withLockedValue { count in
                count += 1
                return count
            }
            if count == self.target {
                self.reached.succeed(())
            }
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        // Fail fast, rather than waiting for a count that won't be reached.
        self.reached.fail(error)
        context.fireErrorCaught(error)
    }
}
