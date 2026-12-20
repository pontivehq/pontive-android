package com.pontive.android

/** Options for one sign-in, forwarded to the hosted page. */
public data class SignInOptions(
    /** Pre-fills the login ID on the hosted page. */
    public val loginHint: String? = null,
    /** The languages to show the hosted page in, most preferred first. */
    public val uiLocales: List<String> = emptyList(),
    /** `login` forces a fresh sign-in; `create` opens sign-up; `consent` asks again. */
    public val prompt: String? = null,
    /** Signs in into this organization. */
    public val organizationId: String? = null,
    /** The API to issue the access token for (RFC 8707): its identifier. */
    public val resource: String? = null,
    /** Extra scopes for this sign-in only, added to the configured ones. */
    public val additionalScopes: List<String> = emptyList(),
    /** Overrides [Configuration.ephemeralBrowsing] for this sign-in. */
    public val ephemeralBrowsing: Boolean? = null,
)
