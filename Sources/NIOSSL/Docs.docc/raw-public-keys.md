# Using raw public keys (RFC 7250)

Authenticate TLS peers with pinned public keys instead of X.509 certificates.

## Overview

A raw public key is the bare public key of a TLS peer, sent in place of an X.509 certificate chain, as described in [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250). There is no certificate authority, no chain, no name, no validity period and no revocation. Trust comes only from the public keys that you configure on each side ahead of time, called _pinned_ keys.

Pinned keys fit when both sides know each other before they connect, for example the services of one organization, or devices that talk to a single backend. They don't fit when you need to authenticate parties that you can't pin ahead of time, because nothing vouches for a key that isn't in your configuration. Use X.509 certificates for those.

SwiftNIO SSL supports the two halves of raw public keys independently, and both are opt-in:

- **Presenting** a raw public key: set ``TLSConfiguration/rawPublicKeyIdentity`` to a private key. Peers that support raw public keys then receive its public key.
- **Trusting** pinned keys: set ``TLSConfiguration/trustedRawPublicKeys``. This side then accepts a peer only if it presents one of these keys, over TLS 1.3.

### Presenting a raw public key

Set ``TLSConfiguration/rawPublicKeyIdentity`` to the private key you want to authenticate with. It must be an RSA, ECDSA P-256, P-384 or P-521, Ed25519 or ML-DSA key. A peer that supports raw public keys receives the matching public key, and the signature in the handshake proves that you hold the private key. Peers that don't support raw public keys receive your X.509 certificate chain instead, if you have one.

A server that authenticates only with a raw public key is created with ``TLSConfiguration/makeServerConfiguration(rawPublicKeyIdentity:)``:

```swift
let serverKey = try NIOSSLPrivateKey(file: "server-key.pem", format: .pem)
let configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: serverKey)
let sslContext = try NIOSSLContext(configuration: configuration)
```

This server has no X.509 identity, so a client that doesn't support raw public keys fails the handshake.

A server can also keep serving clients that only support X.509. Set the raw public key on a configuration that has a certificate chain:

```swift
var configuration = TLSConfiguration.makeServerConfiguration(
    certificateChain: try NIOSSLCertificate.fromPEMFile("cert.pem").map { .certificate($0) },
    privateKey: try .privateKey(.init(file: "key.pem", format: .pem))
)
configuration.rawPublicKeyIdentity = try NIOSSLPrivateKey(file: "rpk-key.pem", format: .pem)
let sslContext = try NIOSSLContext(configuration: configuration)
```

The two identities are independent. They can use different key types, for example an RSA certificate next to a P-256 raw public key, and renewing the certificate doesn't change the raw public key that your peers have pinned.

A client presents a raw public key to authenticate itself to a server that requests a client certificate (mutual TLS):

```swift
var configuration = TLSConfiguration.makeClientConfiguration()
configuration.rawPublicKeyIdentity = try NIOSSLPrivateKey(file: "client-key.pem", format: .pem)
let sslContext = try NIOSSLContext(configuration: configuration)
```

This client still validates the server's X.509 certificate as usual. To authenticate the server by its raw public key too, see <doc:raw-public-keys#Trusting-pinned-keys>.

What a peer receives when it asks for your identity:

| Your identities | Peer accepts raw public keys | Peer accepts only X.509 |
|---|---|---|
| Raw public key and X.509 | A server sends its raw public key. A client offers both, and the server chooses. | The X.509 certificate chain |
| Raw public key only | The raw public key | Nothing usable, so the handshake fails |

Presenting a raw public key has no TLS version requirement. TLS 1.3 encrypts the key you present, so the raw public key server factory sets ``TLSConfiguration/minimumTLSVersion`` to ``TLSVersion/tlsv13``. Under TLS 1.2 or older the key travels in cleartext. Lower the minimum only if you need to serve peers that don't support TLS 1.3. A server built with the X.509 factory has a lower default minimum, so raise it if you don't need those peers.

### Trusting pinned keys

Set ``TLSConfiguration/trustedRawPublicKeys`` to the public keys your peer may authenticate with. This side then accepts only a raw public key from its peer, and only one from the list. The handshake fails if the peer presents an X.509 certificate, presents a key that isn't in the list, or doesn't support TLS 1.3. ``TLSConfiguration/trustRoots``, ``TLSConfiguration/additionalTrustRoots`` and hostname validation are ignored. While ``TLSConfiguration/trustedRawPublicKeys`` is `nil`, the default, this side verifies X.509 certificates as usual.

Create a pinned key with ``NIOSSLPublicKey/init(bytes:format:)``. It takes the peer's public key as a DER or PEM encoded SubjectPublicKeyInfo, which is the `PUBLIC KEY` block in PEM. OpenSSL can export one from a private key:

```bash
openssl pkey -in server-key.pem -pubout -out server-key.pub.pem
```

```swift
let serverPublicKey = try NIOSSLPublicKey(bytes: Array(serverPublicKeyPEM.utf8), format: .pem)
```

This throws ``NIOSSLExtraError/failedToLoadPublicKey`` unless the bytes hold a single public key. Not every key type can be a pin, see the requirements below.

A client that accepts only the pinned server key:

```swift
var configuration = TLSConfiguration.makeClientConfiguration()
configuration.minimumTLSVersion = .tlsv13
configuration.trustedRawPublicKeys = [serverPublicKey]
// For mutual TLS, the client also presents its own key.
configuration.rawPublicKeyIdentity = clientKey
let sslContext = try NIOSSLContext(configuration: configuration)
```

Assign the whole list, as above. ``TLSConfiguration/trustedRawPublicKeys`` defaults to `nil`, and appending to the `nil` default with `?.append` does nothing, so the configuration would keep verifying X.509 certificates.

A server that requires every client to authenticate with a pinned key:

```swift
var configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: serverKey)
configuration.trustedRawPublicKeys = [clientPublicKey]
configuration.certificateVerification = .noHostnameVerification
let sslContext = try NIOSSLContext(configuration: configuration)
```

A client that presents another key, an X.509 certificate or no key at all fails the handshake with this server.

In TLS 1.3 a client completes its handshake before the server checks the client's key. If the server rejects the key, the client sees `handshakeCompleted` first. The server's alert follows as an error, and the connection closes. On a client, `handshakeCompleted` therefore means that the client has authenticated the server, not that the server has accepted the client.

A side with pinned keys needs:

- **At least one key.** An empty ``TLSConfiguration/trustedRawPublicKeys`` is a configuration error.
- **Keys that can authenticate a TLS peer.** Every pinned key must be an RSA, ECDSA P-256, P-384 or P-521, Ed25519 or ML-DSA key. BoringSSL rejects a peer's raw public key of any other type, so such a pin could never match.
- **TLS 1.3.** ``TLSConfiguration/minimumTLSVersion`` must be ``TLSVersion/tlsv13``, and ``TLSConfiguration/maximumTLSVersion`` must not be lower. The client factory defaults the minimum to `.tlsv1`, so set it. The raw public key server factory already uses `.tlsv13`.
- **Verification.** ``TLSConfiguration/certificateVerification`` must be ``CertificateVerification/fullVerification`` or ``CertificateVerification/noHostnameVerification``. They behave the same here, because no hostname is checked either way. The client factory defaults to `.fullVerification`, and ``TLSConfiguration/makeServerConfigurationWithMTLS(certificateChain:privateKey:trustRoots:)`` to `.noHostnameVerification`. The other two server factories default to `.none`, so a server made with one of them that pins client keys sets it.

Creating a ``NIOSSLContext`` from a configuration that breaks these rules throws ``NIOSSLExtraError/invalidRawPublicKeyConfiguration``. The error description names the option.

### Identifying the peer

After a successful handshake, you can ask which raw public key the peer authenticated with:

- ``NIOSSLHandler/peerAuthenticatedRawPublicKey``, from the channel's event loop;
- `Channel.nioSSL_peerAuthenticatedRawPublicKey()`, which you can call from any thread and which returns an `EventLoopFuture`;
- `ChannelPipeline.SynchronousOperations.nioSSL_peerAuthenticatedRawPublicKey()`, from the channel's event loop.

The key is already available when `handshakeCompleted` fires:

```swift
import NIOCore
import NIOSSL
import NIOTLS  // For TLSUserEvent, which NIOSSL doesn't re-export.

final class PeerIdentityHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private let peersByKey: [NIOSSLPublicKey: String]

    init(peersByKey: [NIOSSLPublicKey: String]) {
        self.peersByKey = peersByKey
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? TLSUserEvent, case .handshakeCompleted = event,
            let peerKey = try? context.pipeline.syncOperations.nioSSL_peerAuthenticatedRawPublicKey(),
            let peer = self.peersByKey[peerKey]
        {
            // `peerKey` is one of your pins, and the peer authenticated with it.
            print("Connected to \(peer)")
        }
        context.fireUserInboundEventTriggered(event)
    }
}
```

``NIOSSLPublicKey`` is `Equatable` and `Hashable`. Two keys are equal if their canonical SubjectPublicKeyInfo encodings are, so the peer's key equals the pinned key however either was encoded.

The accessors return `nil` until this side's handshake has completed successfully, and when the peer didn't authenticate with a raw public key. This differs from ``NIOSSLHandler/peerCertificate``, which reports the peer's certificate as soon as it arrives. Waiting for success is deliberate. BoringSSL records a peer's key when the peer sends it, which is before the key is checked against your pins and before the peer proves that it holds the private key. Anyone can present a pinned key, because public keys are public. So a failed handshake never attributes a key to the peer, not even from `channelInactive`.

Only this side's handshake counts. In TLS 1.3 a client completes its handshake before the server checks the client's key (see above), so a client that the server then rejects still reports the server's key, which the client has verified.

On a server, a successful handshake doesn't always contain the client's key. A client that resumes a TLS 1.3 session authenticates with the session's resumption secret instead of its private key, and the accessors report the key that the client authenticated with in the handshake that established the session. That handshake checked the key against the same pins, because a session can only be resumed with the ``NIOSSLContext`` that created it. NIOSSL clients never resume sessions, so on a client the key always comes from the current handshake.

The `Channel` and pipeline accessors look up the ``NIOSSLHandler`` in the channel's pipeline. Once the handler has left the pipeline, for example after the channel has closed, they fail with `ChannelPipelineError.notFound`. Reads from `channelInactive` still work, and so does ``NIOSSLHandler/peerAuthenticatedRawPublicKey`` on a handler that you kept a reference to.

### Security considerations

- **The key is the identity.** A raw public key carries no name, so no hostname is checked. If you pass a server hostname to a client handler, it is still sent as SNI, but nothing verifies it. If your application needs a name for a peer, map the keys to names yourself, as in the example above.
- **There is no expiry and no revocation.** A pinned key stays trusted until you remove it, and removing it takes a new configuration and a new ``NIOSSLContext``. Several pinned keys allow rotation: pin the new key next to the old one, switch the presenting side to the new private key, and drop the old pin afterwards.
- **A resumed session doesn't repeat the proof of possession.** A server issues session tickets, and a client that supports resumption, other than NIOSSL, can use one to reconnect without signing with its private key (see <doc:raw-public-keys#Identifying-the-peer>). With BoringSSL's defaults, a ticket stays valid for up to 2 days after the connection that issued it, and resumptions stop 7 days after the client last signed with its key. A new ``NIOSSLContext`` doesn't accept the tickets of an old one, so dropping a pin also ends the sessions of that key.
- **A server prefers the raw public key.** A server that holds both identities presents its raw public key whenever the client accepts one, even if the client lists X.509 first. A client that holds both identities offers both, and the server chooses.
- **``TLSConfiguration/signingSignatureAlgorithms`` filters both identities.** The list applies to the raw public key as well as to the X.509 identity. A list without an algorithm that the raw public key can sign with disables it: `[.rsaPssRsaeSha256]` leaves a P-256 key unable to sign, so handshakes that need it fail.
- **A client with only a raw public key can fail against servers that request X.509.** Such a client offers only raw public keys. If the server requests a client certificate but only accepts X.509, the handshake fails, even when client authentication is optional on the server. Give the client an X.509 identity too (``TLSConfiguration/certificateChain`` and ``TLSConfiguration/privateKey``) to reach these servers.
- **Verification doesn't fall back.** A side with pinned keys never accepts an X.509 certificate, whoever signed it. An empty list of pins is a configuration error, not a fallback to X.509 verification, so pins that all failed to load can't go unnoticed. A list that lost only some of its pins is still a valid configuration, though: it trusts the keys that remain, and peers with the lost keys fail the handshake. Pre-shared keys can't bypass the pins either: NIOSSL only supports them up to TLS 1.2, which this configuration doesn't allow.
- **Privacy.** Under TLS 1.2 or older, the key you present travels in cleartext. A client that uses raw public keys also announces this in its ClientHello, which isn't encrypted.

### Limitations

- **Verification accepts either X.509 or raw public keys, never both.** A side that sets ``TLSConfiguration/trustedRawPublicKeys`` accepts only raw public keys from its peer. A side that leaves it `nil` can only verify X.509 certificates. Presenting both kinds of identity is supported.
- **Verification requires TLS 1.3.** A peer that only supports TLS 1.2 or older can't be verified.
- **Client authentication can't be optional.** A server with pinned keys requires every client to present one of them. ``CertificateVerification/none`` and ``CertificateVerification/optionalVerification`` are configuration errors.
- **A custom private key can't be a raw public key identity.** ``NIOSSLCustomPrivateKey`` has no way to provide the public key. A ``TLSConfiguration/rawPublicKeyIdentity`` that wraps one throws ``NIOSSLExtraError/invalidRawPublicKeyConfiguration`` when you create the ``NIOSSLContext``. A custom private key still works as the X.509 ``TLSConfiguration/privateKey`` next to a raw public key.
- **``TLSConfiguration/rawPublicKeyIdentity`` can't be combined with ``TLSConfiguration/sslContextCallback``.** The callback can only replace the X.509 identity, so peers that support raw public keys would keep receiving the context's raw public key. This also throws ``NIOSSLExtraError/invalidRawPublicKeyConfiguration``.
- **Custom verification callbacks are rejected.** A custom verification callback would replace the pin check. Creating a ``NIOSSLClientHandler`` or ``NIOSSLClientTLSProvider`` with one, or with an additional peer certificate verification callback, from a context whose configuration sets ``TLSConfiguration/trustedRawPublicKeys`` therefore throws ``NIOSSLExtraError/invalidRawPublicKeyConfiguration``. So does ``NIOSSLServerHandler``'s deprecated throwing initializer. Its other initializers can't throw, so they trap with `fatalError` instead, in every build mode.

## Topics

### Related Configuration

- ``TLSConfiguration/rawPublicKeyIdentity``
- ``TLSConfiguration/trustedRawPublicKeys``
- ``TLSConfiguration/makeServerConfiguration(rawPublicKeyIdentity:)``
- ``TLSConfiguration/minimumTLSVersion``
- ``TLSConfiguration/maximumTLSVersion``
- ``TLSConfiguration/certificateVerification``
- ``TLSConfiguration/signingSignatureAlgorithms``

### Public Keys and Peer Identity

- ``NIOSSLPublicKey``
- ``NIOSSLPublicKey/init(bytes:format:)``
- ``NIOSSLHandler/peerAuthenticatedRawPublicKey``
- ``NIOSSLExtraError/failedToLoadPublicKey``
- ``NIOSSLExtraError/invalidRawPublicKeyConfiguration``
