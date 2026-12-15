package com.ewc.eudi_wallet_oidc_android.services.issue.credential

import com.ewc.eudi_wallet_oidc_android.logging.Logger
import com.nimbusds.jose.jwk.ECKey
import com.ewc.eudi_wallet_oidc_android.models.CredentialRequest
import okhttp3.ResponseBody
import com.ewc.eudi_wallet_oidc_android.models.TokenResponse
import com.ewc.eudi_wallet_oidc_android.services.issue.authorization.IssuanceSession
import com.ewc.eudi_wallet_oidc_android.services.issue.authorization.WalletAttestation
import com.ewc.eudi_wallet_oidc_android.services.issue.authorization.WalletIdentity
import com.ewc.eudi_wallet_oidc_android.services.issue.credential.proof.CredentialProofFactory
import com.ewc.eudi_wallet_oidc_android.services.network.ApiManager
import com.ewc.eudi_wallet_oidc_android.services.network.DPoPNonceChallenge
import com.ewc.eudi_wallet_oidc_android.services.network.DPoPNonceStore
import com.ewc.eudi_wallet_oidc_android.services.network.HttpCall
import com.ewc.eudi_wallet_oidc_android.services.nonceRequest.NonceService
import com.ewc.eudi_wallet_oidc_android.services.utils.DPoPProofService
import com.ewc.eudi_wallet_oidc_android.services.utils.ErrorHandler
import com.ewc.eudi_wallet_oidc_android.services.verification.authorisationResponse.JWEEncrypter
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import retrofit2.Response

/**
 * Asks the issuer for a credential: obtain a nonce, sign a proof, send, read the answer.
 *
 * A pipeline rather than a registry -- the token response decides the request's shape, so there is
 * nothing to select at runtime.
 *
 * Three things this can do that the previous implementation could not, all downstream of
 * [HttpCall] replacing `SafeApiCall`, which discarded the status code and every header before the
 * caller saw them:
 *
 *  - a rejection carries the issuer's own `error` code and the HTTP status;
 *  - section 8.3.1's stale-nonce retry, since the fresh `c_nonce` arrives in the error body;
 *  - RFC 9449's DPoP nonce retry, since that one arrives in a header.
 */
class CredentialRequestResolver(
    private val policy: CredentialRequestPolicy = CredentialRequestPolicy.Default,
) {

    /**
     * @param nonce overrides the `c_nonce`. Left null the resolver obtains one itself, from the
     *   Nonce Endpoint when the issuer publishes one (section 7 -- it is unauthenticated) and
     *   otherwise from the token response. Callers used to do this, which is why a single nonce was
     *   reused for every credential in a multi-credential offer.
     */
    suspend fun resolve(
        session: IssuanceSession,
        wallet: WalletIdentity,
        token: TokenResponse,
        subject: CredentialSubject,
        issuer: String?,
        additionalProofKeys: List<ECKey> = emptyList(),
        attestation: WalletAttestation? = null,
        keyAttestation: String? = null,
        encryption: CredentialEncryption? = null,
        nonce: String? = null,
        dpopNonce: String? = null,
    ): CredentialOutcome {
        val endpoint = session.issuerConfig?.credentialEndpoint
        if (endpoint.isNullOrBlank()) {
            return failed(CredentialRequestException.NoCredentialEndpoint())
        }

        return try {
            // Obtained first: the Nonce Endpoint may hand out this server's DPoP nonce too.
            val cNonce = nonce ?: obtainNonce(session, token)
            send(
                endpoint = endpoint,
                session = session,
                wallet = wallet,
                token = token,
                subject = subject,
                issuer = issuer,
                additionalProofKeys = additionalProofKeys,
                attestation = attestation,
                keyAttestation = keyAttestation,
                encryption = encryption,
                nonce = cNonce,
                // A nonce this very server supplied (RFC 9449) wins. The caller's nonce is the
                // authorisation server's, so it is only reused when that is the same server.
                dpopNonce = DPoPNonceStore.get(endpoint)
                    ?: dpopNonce?.takeIf { DPoPNonceStore.sameOrigin(session.authConfig?.tokenEndpoint, endpoint) },
                allowRetry = true,
            )
        } catch (e: CredentialRequestException) {
            Logger.e(TAG, "credential request failed: ${e.message}")
            CredentialOutcome.Failed(e.toErrorResponse())
        } catch (e: Exception) {
            Logger.e(TAG, "credential request failed unexpectedly", e)
            CredentialOutcome.Failed(
                CredentialRequestException.Unusable(
                    e.message ?: "The credential request failed"
                ).toErrorResponse()
            )
        }
    }

    /**
     * Section 7: a Credential Issuer that requires `c_nonce` values "MUST offer a Nonce Endpoint",
     * and that endpoint "is not a protected resource". Draft issuers instead return `c_nonce` with
     * the token, so that is the fallback.
     */
    private suspend fun obtainNonce(session: IssuanceSession, token: TokenResponse): String? {
        val nonceEndpoint = session.issuerConfig?.nonceEndpoint
        if (!nonceEndpoint.isNullOrBlank()) {
            NonceService().fetchNonce(token.accessToken, nonceEndpoint)
                ?.takeIf { it.isNotBlank() }
                ?.let { return it }
            Logger.d(TAG, "the nonce endpoint returned nothing; falling back to the token's c_nonce")
        }
        return token.cNonce
    }

    private suspend fun send(
        endpoint: String,
        session: IssuanceSession,
        wallet: WalletIdentity,
        token: TokenResponse,
        subject: CredentialSubject,
        issuer: String?,
        additionalProofKeys: List<ECKey>,
        attestation: WalletAttestation?,
        keyAttestation: String?,
        encryption: CredentialEncryption?,
        nonce: String?,
        dpopNonce: String?,
        allowRetry: Boolean,
    ): CredentialOutcome {
        val proofs = CredentialProofFactory.createAll(
            session = session,
            wallet = wallet,
            additionalKeys = additionalProofKeys,
            issuer = issuer,
            nonce = nonce,
            subject = subject,
            keyAttestation = keyAttestation,
        )

        val request = CredentialRequestParameters.build(
            subject = subject,
            proofs = proofs,
            session = session,
            token = token,
            encryption = encryption,
            policy = policy,
        )

        Logger.d(
            TAG,
            "credential request: endpoint=$endpoint subject=${describe(subject)} " +
                "proofs=${request.proofs != null} nonce=${if (nonce.isNullOrBlank()) "none" else "present"} " +
                "keyAttestation=${keyAttestation != null} encryptedRequest=${encryption?.requestEncryptionRequired == true}",
        )

        val accessToken = token.accessToken.orEmpty()
        val dpopKey = attestation?.dpopKey
        val dpop = dpopKey?.let {
            DPoPProofService().generateDPoP(
                httpMethod = "POST",
                targetUri = endpoint,
                dpopKey = it,
                claims = buildMap {
                    put("ath", DPoPProofService().computeAccessTokenHash(accessToken))
                    dpopNonce?.let { value -> put("nonce", value) }
                },
            )
        }
        val authorization = if (dpop != null) "DPoP $accessToken" else "Bearer $accessToken"

        val response: Response<ResponseBody> = HttpCall.call(::credentialTransportFailure) {
            perform(endpoint, request, authorization, dpop, encryption)
        }

        // Every response may rotate this server's nonce (RFC 9449 section 8.2), failures included.
        val issuedDPoPNonce = DPoPNonceChallenge.issuedNonce(response)
        DPoPNonceStore.put(endpoint, issuedDPoPNonce)

        if (response.isSuccessful) {
            return CredentialResponseReader.read(response, encryption)
        }

        val body = HttpCall.errorBody(response)
        // No body, no parsed error: an empty body would otherwise parse to an error with neither
        // code nor description and hide the "refused (HTTP n)" fallback below.
        val error = body?.let { ErrorHandler.processError(it, response.code()) }

        // RFC 9449 section 8 (400, error in the body) or section 9 (401 with WWW-Authenticate: the
        // credential endpoint is a resource server, so this is the form it answers with).
        if (allowRetry && policy.retryOnDPoPNonce && dpopKey != null &&
            DPoPNonceChallenge.isDemand(response, error?.errorCode) && !issuedDPoPNonce.isNullOrBlank()
        ) {
            Logger.d(TAG, "credential endpoint asked for a DPoP nonce; retrying once")
            return send(
                endpoint, session, wallet, token, subject, issuer, additionalProofKeys,
                attestation, keyAttestation,
                encryption, nonce, issuedDPoPNonce, allowRetry = false,
            )
        }

        // A rejected proof is often recoverable by signing again with a fresh nonce. Drafts return
        // it in the error body ("The Credential Issuer MAY return a new `c_nonce` value in an error
        // response"); 1.0 hands nonces out only at the Nonce Endpoint, so a bare `invalid_nonce`
        // means "fetch another". Exactly once, and only if the nonce actually changed.
        //
        // Not when a key attestation travels with the proof: it is bound to the nonce the issuer
        // just rejected and cannot be re-minted here, so the retry would fail on the attestation
        // and report that failure in place of the issuer's first answer.
        val staleProof = error?.errorCode == INVALID_PROOF || error?.errorCode == INVALID_NONCE
        if (allowRetry && policy.retryOnStaleNonce && staleProof && keyAttestation == null) {
            val freshNonce = freshNonceFrom(body)
                ?: session.issuerConfig?.nonceEndpoint?.takeIf { it.isNotBlank() }
                    ?.let { NonceService().fetchNonce(token.accessToken, it) }
                    ?.takeIf { it.isNotBlank() }
            if (!freshNonce.isNullOrBlank() && freshNonce != nonce) {
                Logger.d(TAG, "issuer rejected the proof; re-signing with a fresh nonce and retrying once")
                return send(
                    endpoint, session, wallet, token, subject, issuer, additionalProofKeys,
                    attestation, keyAttestation,
                    encryption, freshNonce, issuedDPoPNonce ?: dpopNonce, allowRetry = false,
                )
            }
        }

        // A 500 rarely carries a usable body, so the request that produced it is the evidence.
        // Bodies are only logged at debug; the proof and any key attestation are sent to this
        // issuer anyway, and neither is a wallet secret.
        Logger.e(TAG, "credential endpoint ${response.code()} error=${error?.errorCode ?: error?.errorDescription}")
        Logger.e(TAG, "credential endpoint ${response.code()} body=${HttpCall.summary(body) ?: "<empty>"}")
        Logger.d(TAG, "the request it refused: ${Gson().toJson(request)}")
        return CredentialOutcome.Failed(
            error ?: CredentialRequestException.Rejected(response.code(), body).toErrorResponse()
        )
    }

    private suspend fun perform(
        endpoint: String,
        request: CredentialRequest,
        authorization: String,
        dpop: String?,
        encryption: CredentialEncryption?,
    ): Response<ResponseBody>? {
        // Section 10: the client "MUST" encrypt when the issuer sets `encryption_required`.
        if (encryption?.requestEncryptionRequired == true) {
            val jwk = encryption.request?.jwk
                ?: throw CredentialRequestException.Unusable(
                    "This issuer requires an encrypted credential request but published no key"
                )
            val type = object : TypeToken<Map<String, Any?>>() {}.type
            val payload: Map<String, Any?> = Gson().fromJson(Gson().toJson(request), type)
            val body = JWEEncrypter().encrypt(payload = payload, jwk = jwk)
                .toRequestBody("application/jwt".toMediaType())
            return ApiManager.api.getService()
                ?.getCredentialEncrypted(endpoint, "application/jwt", authorization, dpop, body)
        }
        return ApiManager.api.getService()
            ?.getCredential(endpoint, "application/json", authorization, dpop, request)
    }

    /** The `c_nonce` an issuer may put in an error response, section 8.3.1. */
    private fun freshNonceFrom(body: String?): String? = runCatching {
        org.json.JSONObject(body ?: return null).optString("c_nonce").takeIf { it.isNotBlank() }
    }.getOrNull()

    private fun describe(subject: CredentialSubject) = when (subject) {
        is CredentialSubject.ByIdentifier -> "credential_identifier=${subject.credentialIdentifier}"
        is CredentialSubject.ByConfiguration -> "credential_configuration_id=${subject.credentialConfigurationId}"
        is CredentialSubject.LegacyFormat -> "format=${subject.format} vct=${subject.vct} doctype=${subject.docType}"
    }

    private fun failed(e: CredentialRequestException) = CredentialOutcome.Failed(e.toErrorResponse())

    private companion object {
        const val TAG = "CredentialRequest"
        const val INVALID_PROOF = "invalid_proof"
        const val INVALID_NONCE = "invalid_nonce"
    }
}
