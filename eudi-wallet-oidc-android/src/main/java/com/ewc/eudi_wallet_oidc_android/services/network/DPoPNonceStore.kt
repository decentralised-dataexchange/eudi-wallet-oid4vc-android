package com.ewc.eudi_wallet_oidc_android.services.network

import java.net.URI
import java.util.concurrent.ConcurrentHashMap

/**
 * The DPoP nonce each server last supplied, keyed by origin (RFC 9449 section 8 and 9).
 *
 * A nonce belongs to the server that issued it: the authorization server's nonce means nothing to
 * the credential endpoint (a resource server) when they are separate services, as they are with
 * Mastercard. Where both are one server (OWS) they share an origin and so share the entry, which
 * is why nothing changes there.
 *
 * Nonces are never trusted for long: a server that has rotated its nonce answers `use_dpop_nonce`
 * with the new one, and the callers retry once with it.
 */
object DPoPNonceStore {

    private const val TTL_MS = 5 * 60 * 1000L

    private data class Entry(val nonce: String, val at: Long)

    private val nonces = ConcurrentHashMap<String, Entry>()

    /** The nonce last supplied by the server [url] points at, if still fresh, or null. */
    fun get(url: String?): String? {
        val origin = originOf(url) ?: return null
        val entry = nonces[origin] ?: return null
        if (System.currentTimeMillis() - entry.at > TTL_MS) {
            nonces.remove(origin)
            return null
        }
        return entry.nonce
    }

    /** Remembers [nonce] for the server [url] points at. Blank nonces are ignored. */
    fun put(url: String?, nonce: String?) {
        if (nonce.isNullOrBlank()) return
        originOf(url)?.let { nonces[it] = Entry(nonce, System.currentTimeMillis()) }
    }

    fun clear() = nonces.clear()

    fun sameOrigin(a: String?, b: String?): Boolean {
        val first = originOf(a) ?: return false
        return first == originOf(b)
    }

    private fun originOf(url: String?): String? = runCatching {
        val uri = URI(url ?: return null)
        val scheme = uri.scheme?.lowercase() ?: return null
        val host = uri.host?.lowercase() ?: return null
        val port = if (uri.port != -1) uri.port else if (scheme == "https") 443 else if (scheme == "http") 80 else -1
        "$scheme://$host:$port"
    }.getOrNull()
}
