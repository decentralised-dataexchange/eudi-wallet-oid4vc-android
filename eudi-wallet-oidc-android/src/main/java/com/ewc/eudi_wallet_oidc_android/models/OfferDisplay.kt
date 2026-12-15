package com.ewc.eudi_wallet_oidc_android.models

import com.google.gson.Gson
import com.google.gson.JsonElement
import com.google.gson.annotations.SerializedName

/**
 * Display data a Credential Offer may carry next to the grants, as the Mastercard DPC issuance
 * (Credential Issuance Facilitator) sends it:
 *
 * `"display": [{ "locale": "en-US", "card": { "last_four": "1234", "card_art": [...],
 *   "network_branding": { "network": "mastercard", "branding": { "name": "Mastercard" } } } }]`
 *
 * Everything is optional; an offer without it parses as before.
 */
data class OfferDisplay(
    @SerializedName("locale") var locale: String? = null,
    @SerializedName("card") var card: OfferCard? = null,
)

data class OfferCard(
    @SerializedName("last_four") var lastFour: String? = null,
    @SerializedName("card_art") var cardArt: List<OfferCardArt>? = null,
    @SerializedName("network_branding") var networkBranding: OfferNetworkBranding? = null,
)

data class OfferCardArt(
    @SerializedName("theme") var theme: String? = null,
    @SerializedName("image_url") var imageUrl: String? = null,
)

data class OfferNetworkBranding(
    @SerializedName("network") var network: String? = null,
    @SerializedName("branding") var branding: OfferBranding? = null,
)

data class OfferBranding(
    @SerializedName("name") var name: String? = null,
)

/** Reads an offer's raw `display` element; anything that is not the expected shape gives null. */
fun JsonElement?.toOfferDisplays(): List<OfferDisplay>? = try {
    if (this == null || !this.isJsonArray) null
    else Gson().fromJson(this, Array<OfferDisplay>::class.java)?.toList()
} catch (_: Exception) {
    null
}
