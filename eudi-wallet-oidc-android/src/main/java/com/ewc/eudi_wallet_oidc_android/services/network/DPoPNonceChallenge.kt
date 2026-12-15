package com.ewc.eudi_wallet_oidc_android.services.network

import retrofit2.Response

/**
 * Recognises RFC 9449's "use a DPoP nonce" answer, in both shapes it takes:
 *
 *  - section 8, an authorization server: `400` with `error: use_dpop_nonce` in the JSON body;
 *  - section 9, a resource server (the credential and deferred credential endpoints): `401` with
 *    `WWW-Authenticate: DPoP error="use_dpop_nonce"` and usually no body at all.
 *
 * Either way the new nonce is in the `DPoP-Nonce` header.
 */
internal object DPoPNonceChallenge {

    const val HEADER = "DPoP-Nonce"
    const val USE_DPOP_NONCE = "use_dpop_nonce"

    /** The nonce the server supplied on [response], success or failure. */
    fun issuedNonce(response: Response<*>): String? =
        response.headers()[HEADER]?.takeIf { it.isNotBlank() }

    /**
     * True when [response] is a demand for a DPoP nonce.
     *
     * @param bodyErrorCode the `error` read from a JSON body, when there was one.
     */
    fun isDemand(response: Response<*>, bodyErrorCode: String?): Boolean = when (response.code()) {
        400 -> bodyErrorCode == USE_DPOP_NONCE
        401 -> bodyErrorCode == USE_DPOP_NONCE || wwwAuthenticateNamesNonceError(response)
        else -> false
    }

    private fun wwwAuthenticateNamesNonceError(response: Response<*>): Boolean =
        response.headers().values("WWW-Authenticate").any { challenge ->
            Regex("""error\s*=\s*"?$USE_DPOP_NONCE"?""", RegexOption.IGNORE_CASE).containsMatchIn(challenge)
        }
}
