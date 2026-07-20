package com.ewc.eudi_wallet_oidc_android.services.proximity

/**
 * Models for ISO/IEC 18013-5 proximity (device retrieval) request processing.
 *
 * Modelled on the EUDI reference wallet's RequestedDocument / DisclosedDocument
 * shape so the consuming app can drive consent UI in a familiar way. The BLE
 * transport and session encryption live outside this SDK (in the host's
 * `mdoc-ble` module); this SDK owns request interpretation and response building.
 */

/** A single mdoc data element identified by namespace + element identifier. */
data class MdocItem(
    val namespace: String,
    val elementIdentifier: String,
)

/**
 * One document the verifier is asking for, parsed from the DeviceRequest.
 *
 * @property docType the requested mdoc doctype (e.g. `org.iso.18013.5.1.mDL`).
 * @property requestedItems requested elements → `intentToRetain` flag.
 * @property isReaderAuthenticated whether a `readerAuth` signature was present.
 */
data class RequestedDocument(
    val docType: String,
    val requestedItems: Map<MdocItem, Boolean>,
    val isReaderAuthenticated: Boolean,
)

/** The result of processing a DeviceRequest: what the verifier asked for. */
data class ProcessedProximityRequest(
    val version: String,
    val requestedDocuments: List<RequestedDocument>,
)

/** One document the user agreed to disclose (subset of the requested items). */
data class DisclosedDocument(
    val docType: String,
    val disclosedItems: List<MdocItem>,
)

/** The user-approved disclosure set, fed back to build the DeviceResponse. */
data class DisclosedDocuments(
    val documents: List<DisclosedDocument>,
)
