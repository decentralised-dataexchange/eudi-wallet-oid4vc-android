package com.ewc.eudi_wallet_oidc_android.services.proximity

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.UnicodeString
import com.ewc.eudi_wallet_oidc_android.models.Document
import com.ewc.eudi_wallet_oidc_android.models.IssuerSigned
import com.ewc.eudi_wallet_oidc_android.models.VpToken
import com.ewc.eudi_wallet_oidc_android.models.DeviceSigned
import com.ewc.eudi_wallet_oidc_android.services.utils.CborUtils
import com.ewc.eudi_wallet_oidc_android.services.verification.deviceSigned.buildDeviceAuthenticationBytes
import com.ewc.eudi_wallet_oidc_android.services.verification.deviceSigned.buildDeviceSignatureCoseSign1
import com.ewc.eudi_wallet_oidc_android.services.verification.deviceSigned.buildProtectedHeader
import com.ewc.eudi_wallet_oidc_android.services.verification.deviceSigned.encodeEmptyDeviceNameSpaces
import java.io.ByteArrayInputStream
import java.security.PrivateKey

/**
 * Builds the ISO/IEC 18013-5 `DeviceResponse` for the proximity flow from the
 * user-approved [DisclosedDocuments].
 *
 * This mirrors the DC-API response build (match credential by docType → keep only
 * the disclosed items → device-authenticate over the SessionTranscript → encode),
 * with two proximity-specific differences:
 *  - the SessionTranscript is supplied by the caller (built by the BLE/session
 *    layer for QR engagement), and
 *  - the result is the **unencrypted** DeviceResponse — the proximity session
 *    layer applies AES-256-GCM (clause 9.1.1.5), so no HPKE here.
 *
 * `issuerAuth` is copied verbatim and the original `IssuerSignedItem` bytes are
 * preserved, so the verifier's MSO digest checks still pass.
 */
object ProximityResponseGenerator {

    /**
     * @param disclosed user-approved documents/items to disclose.
     * @param credentials base64url-encoded mdoc (IssuerSigned) credentials to draw from.
     * @param sessionTranscriptBytes `SessionTranscriptBytes` (`#6.24(bstr .cbor SessionTranscript)`)
     *   from the session layer; the inner array is used for DeviceAuthentication.
     * @param deviceKey EC P-256 private key for device authentication (null → no deviceAuth).
     * @return the CBOR-encoded `DeviceResponse` (unencrypted), or null if nothing matched.
     */
    fun generateDeviceResponse(
        disclosed: DisclosedDocuments,
        credentials: List<String>,
        sessionTranscriptBytes: ByteArray,
        deviceKey: PrivateKey?,
    ): ByteArray? {
        val sessionTranscript = toTranscriptArray(sessionTranscriptBytes)

        val documents = disclosed.documents.mapNotNull { disclosedDoc ->
            buildDocument(disclosedDoc, credentials, sessionTranscript, deviceKey)
        }
        if (documents.isEmpty()) return null

        val vpToken = VpToken(version = "1.0", documents = documents, status = 0)
        return CborUtils.encodeMDocToCbor(vpToken)
    }

    @OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)
    private fun buildDocument(
        disclosed: DisclosedDocument,
        credentials: List<String>,
        sessionTranscript: CborArray,
        deviceKey: PrivateKey?,
    ): Document? {
        val credential = findCredentialByDocType(credentials, disclosed.docType) ?: return null

        val cborBytes = kotlin.io.encoding.Base64.UrlSafe.decode(padBase64Url(credential))
        val root = CborDecoder(ByteArrayInputStream(cborBytes)).decode().firstOrNull() as? CborMap
            ?: return null
        val issuerAuth = root[UnicodeString("issuerAuth")] as? CborArray ?: return null
        val nameSpaces = root[UnicodeString("nameSpaces")] as? CborMap ?: return null

        val filtered = filterByDisclosedItems(nameSpaces, disclosed.disclosedItems)

        return Document(
            docType = disclosed.docType,
            issuerSigned = IssuerSigned(nameSpaces = filtered ?: nameSpaces, issuerAuth = issuerAuth),
            deviceSigned = buildDeviceSigned(deviceKey, sessionTranscript, disclosed.docType),
        )
    }

    private fun buildDeviceSigned(
        deviceKey: PrivateKey?,
        sessionTranscript: CborArray,
        docType: String,
    ): DeviceSigned {
        val emptyNamespaces = encodeEmptyDeviceNameSpaces()
        val deviceAuth = CborMap()
        if (deviceKey != null) {
            val deviceAuthBytes = buildDeviceAuthenticationBytes(
                sessionTranscriptArray = sessionTranscript,
                docType = docType,
                deviceNameSpacesBytes = emptyNamespaces,
            )
            val coseSign1 = buildDeviceSignatureCoseSign1(
                deviceAuthenticationBytes = deviceAuthBytes,
                protectedHeaderBytes = buildProtectedHeader(),
                privateKey = deviceKey,
            )
            deviceAuth.put(UnicodeString("deviceSignature"), coseSign1)
        }
        return DeviceSigned(nameSpaces = emptyNamespaces, deviceAuth = deviceAuth)
    }

    /** Keep only the disclosed elements per namespace, preserving original item bytes. */
    private fun filterByDisclosedItems(nameSpaces: CborMap, disclosed: List<MdocItem>): CborMap? {
        val wantedByNamespace = disclosed.groupBy({ it.namespace }, { it.elementIdentifier })
            .mapValues { it.value.toSet() }

        val filtered = CborMap()
        var hasEntries = false
        for (key in nameSpaces.keys) {
            val namespace = (key as? UnicodeString)?.string ?: continue
            val wanted = wantedByNamespace[namespace] ?: continue
            val items = nameSpaces[key] as? CborArray ?: continue

            val kept = CborArray()
            var hasItems = false
            for (item in items.dataItems) {
                val bytes = (item as? ByteString)?.bytes ?: continue
                val decodedMap = CborDecoder(ByteArrayInputStream(bytes)).decode()
                    .firstOrNull() as? CborMap ?: continue
                val identifier = (decodedMap[UnicodeString("elementIdentifier")] as? UnicodeString)?.string
                if (identifier != null && identifier in wanted) {
                    kept.add(item) // original, verbatim — MSO digests must still verify
                    hasItems = true
                }
            }
            if (hasItems) {
                filtered.put(key, kept)
                hasEntries = true
            }
        }
        return if (hasEntries) filtered else null
    }

    @OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)
    private fun findCredentialByDocType(credentials: List<String>, docType: String): String? {
        for (credential in credentials) {
            if (credential.contains(".")) continue // skip non-CBOR (e.g. SD-JWT) entries
            try {
                val cborBytes = kotlin.io.encoding.Base64.UrlSafe.decode(padBase64Url(credential))
                val root = CborDecoder(ByteArrayInputStream(cborBytes)).decode()
                    .firstOrNull() as? CborMap ?: continue
                val issuerAuth = root[UnicodeString("issuerAuth")] ?: continue
                if (docTypeOf(issuerAuth) == docType) return credential
            } catch (_: Exception) {
                continue
            }
        }
        return null
    }

    /** Extract docType from the MSO carried in issuerAuth (COSE_Sign1 payload). */
    private fun docTypeOf(issuerAuth: DataItem): String? {
        if (issuerAuth !is CborArray) return null
        for (element in issuerAuth.dataItems) {
            if (element !is ByteString) continue
            try {
                val nested = CborDecoder(ByteArrayInputStream(element.bytes)).decode().firstOrNull()
                    ?: continue
                if (nested.tag?.value == 24L && nested is ByteString) {
                    val inner = CborDecoder(ByteArrayInputStream(nested.bytes)).decode()
                        .firstOrNull() as? CborMap ?: continue
                    (inner[UnicodeString("docType")] as? UnicodeString)?.string
                        ?.let { if (it.isNotEmpty()) return it }
                }
                if (nested is CborMap) {
                    (nested[UnicodeString("docType")] as? UnicodeString)?.string
                        ?.let { if (it.isNotEmpty()) return it }
                }
            } catch (_: Exception) {
                continue
            }
        }
        return null
    }

    /** Unwrap `SessionTranscriptBytes` (#6.24(bstr ...)) to the SessionTranscript array. */
    /** The SessionTranscript as encoded: the bytes inside the tag 24 of `SessionTranscriptBytes`, or the bytes as given. */
    internal fun transcriptEncoding(sessionTranscriptBytes: ByteArray): ByteArray {
        val item = CborDecoder(ByteArrayInputStream(sessionTranscriptBytes)).decode().firstOrNull()
        return if (item is ByteString && item.tag?.value == 24L) item.bytes else sessionTranscriptBytes
    }

    private fun toTranscriptArray(sessionTranscriptBytes: ByteArray): CborArray {
        val item = CborDecoder(ByteArrayInputStream(sessionTranscriptBytes)).decode().firstOrNull()
        val unwrapped = if (item is ByteString && item.tag?.value == 24L) {
            CborDecoder(ByteArrayInputStream(item.bytes)).decode().firstOrNull()
        } else {
            item
        }
        return unwrapped as? CborArray
            ?: throw IllegalArgumentException("SessionTranscript is not a CBOR array")
    }

    private fun padBase64Url(input: String): String {
        val mod = input.length % 4
        return if (mod == 0) input else input + "=".repeat(4 - mod)
    }
}
