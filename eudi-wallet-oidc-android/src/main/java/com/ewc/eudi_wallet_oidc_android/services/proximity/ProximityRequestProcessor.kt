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

    /** Parse the decrypted DeviceRequest CBOR into the requested-documents model. */
    fun process(deviceRequestBytes: ByteArray): ProcessedProximityRequest {
        val parsed = DeviceRequestParser.parse(deviceRequestBytes)

        val requestedDocuments = parsed.docRequests.map { docRequest ->
            val items = LinkedHashMap<MdocItem, Boolean>()
            for ((namespace, elements) in docRequest.requestedNamespaces) {
                for ((elementId, intentToRetain) in elements) {
                    items[MdocItem(namespace, elementId)] = intentToRetain
                }
            }
            RequestedDocument(
                docType = docRequest.docType,
                requestedItems = items,
                isReaderAuthenticated = docRequest.readerAuth != null,
            )
        }

        return ProcessedProximityRequest(
            version = parsed.version,
            requestedDocuments = requestedDocuments,
        )
    }
}
