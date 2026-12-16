package com.ewc.eudi_wallet_oidc_android.services.proximity

import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import com.ewc.eudi_wallet_oidc_android.services.verification.deviceSigned.convertDerToP1363
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

class ReaderAuthVerifierTest {

    // A P-256 test reader key with a self-signed certificate (O=Test Reader Org), and an expired one.
    private val readerKey: PrivateKey = KeyFactory.getInstance("EC")
        .generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQga8r79w/YNVVInZamQb7XevfgFP6RMAu49JQ5LX9XnnShRANCAASg5Oj0+75pUFTXu6ygp/cobQ/c8l+NyRoPKqYk9Zo1GdMTeNn7Qa8sLEJlJ+ltYMq57ixi7frpi1agNrLbxO/G")))
    private val readerCert = Base64.getDecoder().decode("MIIBzjCCAXWgAwIBAgIUGIIT3YEBImXTHt+mWF85B3mFiP8wCgYIKoZIzj0EAwIwPTELMAkGA1UEBhMCU0UxGDAWBgNVBAoMD1Rlc3QgUmVhZGVyIE9yZzEUMBIGA1UEAwwLVGVzdCBSZWFkZXIwHhcNMjYxMjExMTAzNTU2WhcNMzYxMjA4MTAzNTU2WjA9MQswCQYDVQQGEwJTRTEYMBYGA1UECgwPVGVzdCBSZWFkZXIgT3JnMRQwEgYDVQQDDAtUZXN0IFJlYWRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKDk6PT7vmlQVNe7rKCn9yhtD9zyX43JGg8qpiT1mjUZ0xN42ftBrywsQmUn6W1gyrnuLGLt+umLVqA2stvE78ajUzBRMB0GA1UdDgQWBBSjyOWwKk0r/R6NSEZ3rudqf6FubTAfBgNVHSMEGDAWgBSjyOWwKk0r/R6NSEZ3rudqf6FubTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIGrQnlsAi0bKPKl3OLyes3+58f4a0Jtog/TzxvWtvry2AiBitsoKI8zLaBFIL8GLTCtAxGFLRMgS9srOs0qt9lCB8Q==")
    private val expiredCert = Base64.getDecoder().decode("MIIBhzCCAS2gAwIBAgIUBYIimKuKlFi6H3ZVD3apBhcuVnUwCgYIKoZIzj0EAwIwGTEXMBUGA1UECgwORXhwaXJlZCBSZWFkZXIwHhcNMjAwMTAxMDAwMDAwWhcNMjEwMTAxMDAwMDAwWjAZMRcwFQYDVQQKDA5FeHBpcmVkIFJlYWRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKDk6PT7vmlQVNe7rKCn9yhtD9zyX43JGg8qpiT1mjUZ0xN42ftBrywsQmUn6W1gyrnuLGLt+umLVqA2stvE78ajUzBRMB0GA1UdDgQWBBSjyOWwKk0r/R6NSEZ3rudqf6FubTAfBgNVHSMEGDAWgBSjyOWwKk0r/R6NSEZ3rudqf6FubTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIFE+uPxlfSockIxOAdw9kfm1QxYpXYd9NXyt48GEgNGwAiEA4akQk1MRfCWrcN3qC826ZMuSPmFnXxDBEoxWdCkBah8=")

    private val transcript = CborArray().apply {
        add(SimpleValue.NULL)
        add(SimpleValue.NULL)
        add(CborArray().apply { add(UnicodeString("test handover")) })
    }

    private val itemsRequestBytes = encode(CborMap().apply {
        put(UnicodeString("docType"), UnicodeString("eu.europa.ec.eudi.pid.1"))
        put(UnicodeString("nameSpaces"), CborMap().apply {
            put(UnicodeString("eu.europa.ec.eudi.pid.1"), CborMap().apply {
                put(UnicodeString("family_name"), SimpleValue.FALSE)
            })
        })
    })

    @Test
    fun signedRequestVerifiesAndNamesTheReader() {
        val processed = ProximityRequestProcessor().process(deviceRequest(readerAuth()), transcriptBytes(transcript))
        val document = processed.requestedDocuments.single()
        assertTrue(document.isReaderAuthenticated)
        assertEquals("Test Reader Org", document.readerAuth?.organisationName)
        assertEquals(Base64.getEncoder().encodeToString(readerCert), document.readerAuth?.certificateChain?.single())
    }

    @Test
    fun unsignedRequestIsNotReaderAuthenticated() {
        val document = ProximityRequestProcessor().process(deviceRequest(null), transcriptBytes(transcript))
            .requestedDocuments.single()
        assertFalse(document.isReaderAuthenticated)
        assertNull(document.readerAuth)
    }

    @Test
    fun signatureFromAnotherSessionIsRefused() {
        val otherSession = CborArray().apply { add(SimpleValue.NULL); add(SimpleValue.NULL); add(SimpleValue.NULL) }
        assertThrows(ReaderAuthException::class.java) {
            ProximityRequestProcessor().process(deviceRequest(readerAuth(signedTranscript = otherSession)), transcriptBytes(transcript))
        }
    }

    @Test
    fun alteredSignatureIsRefused() {
        assertThrows(ReaderAuthException::class.java) {
            ProximityRequestProcessor().process(deviceRequest(readerAuth(tamper = true)), transcriptBytes(transcript))
        }
    }

    @Test
    fun expiredCertificateIsRefused() {
        assertThrows(ReaderAuthException::class.java) {
            ProximityRequestProcessor().process(deviceRequest(readerAuth(certificate = expiredCert)), transcriptBytes(transcript))
        }
    }

    @Test
    fun withoutTranscriptTheSignatureIsNotChecked() {
        val document = ProximityRequestProcessor().process(deviceRequest(readerAuth(tamper = true))).requestedDocuments.single()
        assertFalse(document.isReaderAuthenticated)
    }

    private fun readerAuth(
        signedTranscript: CborArray = transcript,
        certificate: ByteArray = readerCert,
        tamper: Boolean = false,
    ): DataItem {
        val protectedBytes = encode(CborMap().apply { put(UnsignedInteger(1), NegativeInteger(-7)) })
        val readerAuthentication = CborArray().apply {
            add(UnicodeString("ReaderAuthentication"))
            add(signedTranscript)
            add(ByteString(itemsRequestBytes).apply { setTag(24) })
        }
        val toBeSigned = encode(CborArray().apply {
            add(UnicodeString("Signature1"))
            add(ByteString(protectedBytes))
            add(ByteString(ByteArray(0)))
            add(ByteString(encode(ByteString(encode(readerAuthentication)).apply { setTag(24) })))
        })
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(readerKey)
            update(toBeSigned)
            sign()
        }
        val raw = convertDerToP1363(der).also { if (tamper) it[5] = (it[5].toInt() xor 1).toByte() }
        return CborArray().apply {
            add(ByteString(protectedBytes))
            add(CborMap().apply { put(UnsignedInteger(33), ByteString(certificate)) })
            add(SimpleValue.NULL)
            add(ByteString(raw))
        }
    }

    private fun deviceRequest(readerAuth: DataItem?): ByteArray = encode(CborMap().apply {
        put(UnicodeString("version"), UnicodeString("1.0"))
        put(UnicodeString("docRequests"), CborArray().apply {
            add(CborMap().apply {
                put(UnicodeString("itemsRequest"), ByteString(itemsRequestBytes).apply { setTag(24) })
                if (readerAuth != null) put(UnicodeString("readerAuth"), readerAuth)
            })
        })
    })

    private fun transcriptBytes(array: CborArray): ByteArray = encode(ByteString(encode(array)).apply { setTag(24) })

    private fun encode(item: DataItem): ByteArray =
        ByteArrayOutputStream().also { CborEncoder(it).encode(item) }.toByteArray()
}
