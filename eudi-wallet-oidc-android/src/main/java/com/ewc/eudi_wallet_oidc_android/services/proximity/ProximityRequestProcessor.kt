package com.ewc.eudi_wallet_oidc_android.services.proximity

import com.ewc.eudi_wallet_oidc_android.services.dcapi.DeviceRequestParser

/**
 * Processes an ISO/IEC 18013-5 proximity `DeviceRequest` (already decrypted by the
 * transport/session layer) into a [ProcessedProximityRequest] describing what the
 * verifier is asking for.
 *
 * Reuses the existing [DeviceRequestParser] (shared with the DC-API flow); this
 * class only re-shapes the parsed result into the proximity request model.
 */
class ProximityRequestProcessor {

    /**
     * Parse the decrypted DeviceRequest CBOR into the requested-documents model.
     *
     * @param sessionTranscriptBytes the session's `SessionTranscriptBytes`. Given, a DocRequest's
     *   `readerAuth` is verified ([ReaderAuthVerifier]); without it a `readerAuth` is not checked
     *   and the document counts as not reader-authenticated.
     * @throws ReaderAuthException when a `readerAuth` does not verify: the request must be refused.
     */
    fun process(deviceRequestBytes: ByteArray, sessionTranscriptBytes: ByteArray? = null): ProcessedProximityRequest {
        val parsed = DeviceRequestParser.parse(deviceRequestBytes)
        val sessionTranscript = sessionTranscriptBytes?.let { ProximityResponseGenerator.transcriptEncoding(it) }

        val requestedDocuments = parsed.docRequests.map { docRequest ->
            val items = LinkedHashMap<MdocItem, Boolean>()
            for ((namespace, elements) in docRequest.requestedNamespaces) {
                for ((elementId, intentToRetain) in elements) {
                    items[MdocItem(namespace, elementId)] = intentToRetain
                }
            }
            val readerAuth = docRequest.readerAuth?.let { signature ->
                val itemsRequest = docRequest.itemsRequestBytes
                if (sessionTranscript == null || itemsRequest == null) null
                else ReaderAuthVerifier.verify(signature, sessionTranscript, itemsRequest)
            }
            RequestedDocument(
                docType = docRequest.docType,
                requestedItems = items,
                isReaderAuthenticated = readerAuth != null,
                readerAuth = readerAuth,
            )
        }

        return ProcessedProximityRequest(
            version = parsed.version,
            requestedDocuments = requestedDocuments,
        )
    }
}
