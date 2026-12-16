package com.ewc.eudi_wallet_oidc_android.services.proximity

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import com.ewc.eudi_wallet_oidc_android.services.verification.client.RequestObjectCertificates
import com.ewc.eudi_wallet_oidc_android.services.verification.request.PresentationRequestException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import javax.security.auth.x500.X500Principal

/** A `readerAuth` that was present but could not be verified. The request is refused. */
class ReaderAuthException(message: String) : Exception(message)

/**
 * ISO/IEC 18013-5 section 9.1.4 reader authentication: `readerAuth` is a COSE_Sign1 with a
 * detached payload over `ReaderAuthenticationBytes`, which binds the request to this session:
 *
 * ```
 * ReaderAuthentication = ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes]
 * ReaderAuthenticationBytes = #6.24(bstr .cbor ReaderAuthentication)
 * ```
 *
 * The reader's certificate chain is the `x5chain` header (label 33), leaf first. The chain is
 * checked as an OpenID4VP `x509_*` request's is: validity periods and links. Whether the reader
 * is trusted is the host's decision, from [ReaderAuth.certificateChain].
 */
object ReaderAuthVerifier {

    private const val HEADER_ALG = 1L
    private const val HEADER_X5CHAIN = 33L

    /**
     * @param readerAuth the `readerAuth` COSE_Sign1 of a DocRequest.
     * @param sessionTranscript the session's SessionTranscript as encoded: the bytes inside the tag 24
     *   of `SessionTranscriptBytes`. Spliced in as is, since the reader signed exactly these bytes.
     * @param itemsRequestBytes the DocRequest's ItemsRequest, as the bytes inside its tag 24.
     * @throws ReaderAuthException when the signature or the certificate chain does not verify.
     */
    fun verify(readerAuth: DataItem, sessionTranscript: ByteArray, itemsRequestBytes: ByteArray): ReaderAuth {
        val sign1 = (readerAuth as? CborArray)?.dataItems?.takeIf { it.size == 4 }
            ?: throw ReaderAuthException("readerAuth is not a COSE_Sign1")
        val protectedBytes = (sign1[0] as? ByteString)?.bytes
            ?: throw ReaderAuthException("readerAuth has no protected header")
        val protectedHeader = if (protectedBytes.isEmpty()) CborMap() else decode(protectedBytes) as? CborMap
            ?: throw ReaderAuthException("readerAuth protected header is not a map")
        val unprotectedHeader = sign1[1] as? CborMap ?: CborMap()
        val signature = (sign1[3] as? ByteString)?.bytes
            ?: throw ReaderAuthException("readerAuth has no signature")

        val chain = certificateChain(unprotectedHeader[UnsignedInteger(HEADER_X5CHAIN)]
            ?: protectedHeader[UnsignedInteger(HEADER_X5CHAIN)])
        val algorithm = when (val alg = (protectedHeader[UnsignedInteger(HEADER_ALG)] as? NegativeInteger)?.value?.toLong()) {
            -7L -> "SHA256withECDSA"
            -35L -> "SHA384withECDSA"
            -36L -> "SHA512withECDSA"
            else -> throw ReaderAuthException("readerAuth algorithm $alg is not supported")
        }

        // ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes]: a 3-item array (0x83).
        val readerAuthentication = byteArrayOf(0x83.toByte()) +
            encode(UnicodeString("ReaderAuthentication")) +
            sessionTranscript +
            encode(ByteString(itemsRequestBytes).apply { setTag(24) })
        val readerAuthenticationBytes = encode(ByteString(readerAuthentication).apply { setTag(24) })
        val sigStructure = encode(CborArray().apply {
            add(UnicodeString("Signature1"))
            add(ByteString(protectedBytes))
            add(ByteString(ByteArray(0)))
            add(ByteString(readerAuthenticationBytes))
        })

        val leaf = chain.first()
        val valid = try {
            Signature.getInstance(algorithm).run {
                initVerify(leaf.publicKey)
                update(sigStructure)
                verify(rawToDer(signature))
            }
        } catch (e: Exception) {
            false
        }
        if (!valid) throw ReaderAuthException("the reader's signature is not valid")

        try {
            RequestObjectCertificates.checkChain(chain, emptyList())
        } catch (e: PresentationRequestException) {
            throw ReaderAuthException(e.message ?: "the reader's certificate chain is not valid")
        }

        return ReaderAuth(
            certificateChain = chain.map { Base64.getEncoder().encodeToString(it.encoded) },
            organisationName = organisationName(leaf.subjectX500Principal),
        )
    }

    private fun certificateChain(x5chain: DataItem?): List<X509Certificate> {
        val encoded = when (x5chain) {
            is ByteString -> listOf(x5chain.bytes)
            is CborArray -> x5chain.dataItems.map {
                (it as? ByteString)?.bytes ?: throw ReaderAuthException("readerAuth x5chain is not a list of certificates")
            }
            else -> throw ReaderAuthException("readerAuth has no x5chain")
        }
        if (encoded.isEmpty()) throw ReaderAuthException("readerAuth has no x5chain")
        val factory = CertificateFactory.getInstance("X.509")
        return try {
            encoded.map { factory.generateCertificate(ByteArrayInputStream(it)) as X509Certificate }
        } catch (e: Exception) {
            throw ReaderAuthException("readerAuth x5chain could not be read")
        }
    }

    /** The subject's O, or its CN when it has none. */
    private fun organisationName(subject: X500Principal): String? {
        val attributes = subject.getName(X500Principal.RFC2253)
            .split(Regex("(?<!\\\\),"))
            .mapNotNull { part ->
                val index = part.indexOf('=')
                if (index < 0) null else part.substring(0, index).trim().uppercase() to
                    part.substring(index + 1).trim().replace("\\", "")
            }
        return attributes.firstOrNull { it.first == "O" }?.second
            ?: attributes.firstOrNull { it.first == "CN" }?.second
    }

    /** COSE carries ECDSA signatures as r || s; Java verifies DER. */
    private fun rawToDer(raw: ByteArray): ByteArray {
        if (raw.isEmpty() || raw.size % 2 != 0) throw ReaderAuthException("readerAuth signature has the wrong length")
        val half = raw.size / 2
        fun integer(bytes: ByteArray): ByteArray {
            val value = BigInteger(1, bytes).toByteArray()
            return byteArrayOf(0x02, value.size.toByte()) + value
        }
        val body = integer(raw.copyOfRange(0, half)) + integer(raw.copyOfRange(half, raw.size))
        val length = if (body.size < 128) byteArrayOf(body.size.toByte()) else byteArrayOf(0x81.toByte(), body.size.toByte())
        return byteArrayOf(0x30) + length + body
    }

    private fun decode(bytes: ByteArray): DataItem? =
        CborDecoder(ByteArrayInputStream(bytes)).decode().firstOrNull()

    private fun encode(item: DataItem): ByteArray =
        ByteArrayOutputStream().also { CborEncoder(it).encode(item) }.toByteArray()
}
