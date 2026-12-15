package com.ewc.eudi_wallet_oidc_android.services.utils.walletUnitAttestation

import com.ewc.eudi_wallet_oidc_android.logging.Logger
import com.ewc.eudi_wallet_oidc_android.services.network.ApiManager
import com.ewc.eudi_wallet_oidc_android.services.network.HttpCall
import org.json.JSONObject

/**
 * Client side of the Attestation Challenge Endpoint (draft-ietf-oauth-attestation-based-client-auth
 * section 8):
 *
 *  1. the authorisation server metadata lists `challenge_endpoint`
 *     ([com.ewc.eudi_wallet_oidc_android.models.AuthorisationServerWellKnownConfiguration.challengeEndpoint]);
 *  2. the wallet POSTs to it and gets `attestation_challenge`;
 *  3. the wallet adds it as `challenge` to the client attestation PoP
 *     ([WalletUnitAttestationService.generateWUAProofOfPossession]).
 *
 * A fresh challenge can also arrive in the `OAuth-Client-Attestation-Challenge` response header:
 * read it with [fromHeaders].
 */
object AttestationChallengeService {

    private const val TAG = "AttestationChallenge"
    const val HEADER = "OAuth-Client-Attestation-Challenge"

    /** The challenge, or null when there is no endpoint or it gave none. Never throws. */
    suspend fun fetch(challengeEndpoint: String?): String? {
        if (challengeEndpoint.isNullOrBlank()) return null
        return try {
            val response = HttpCall.call({ detail -> Exception(detail ?: "attestation challenge request failed") }) {
                ApiManager.api.getService()?.fetchAttestationChallenge(challengeEndpoint)
            }
            if (!response.isSuccessful) {
                Logger.e(TAG, "challenge endpoint ${response.code()}")
                return null
            }
            val body = response.body()?.string()?.takeIf { it.isNotBlank() } ?: return null
            JSONObject(body).optString("attestation_challenge").takeIf { it.isNotBlank() }
        } catch (e: Exception) {
            Logger.e(TAG, "attestation challenge not fetched: ${e.message}")
            null
        }
    }

    /** A fresh challenge supplied in a response header, or null. */
    fun fromHeaders(headers: okhttp3.Headers): String? =
        headers[HEADER]?.takeIf { it.isNotBlank() }
}
