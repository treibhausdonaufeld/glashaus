// WebAuthn helpers for Glashaus. Binary values travel as base64url strings.
// Both functions always resolve (errors become {error: "..."}), so the server gets an answer.
(function () {
  function toBytes(b64url) {
    const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  function toB64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let bin = "";
    bytes.forEach((b) => (bin += String.fromCharCode(b)));
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function describe(err) {
    if (err && err.name === "NotAllowedError") return "abgebrochen oder Zeit abgelaufen";
    if (err && err.name === "InvalidStateError") return "dieser Passkey ist schon registriert";
    return (err && (err.message || err.name)) || String(err);
  }

  window.glashausPasskeyCreate = async function (options) {
    try {
      if (!window.PublicKeyCredential) return { error: "Dieser Browser kann keine Passkeys" };
      const publicKey = Object.assign({}, options, {
        challenge: toBytes(options.challenge),
        user: Object.assign({}, options.user, { id: toBytes(options.user.id) }),
        excludeCredentials: (options.excludeCredentials || []).map((c) => ({ type: c.type, id: toBytes(c.id) })),
      });
      const cred = await navigator.credentials.create({ publicKey });
      const r = cred.response;
      const publicKeyDer = r.getPublicKey ? r.getPublicKey() : null;
      if (!publicKeyDer) return { error: "Der Browser gibt den öffentlichen Schlüssel nicht heraus" };
      return {
        id: toB64url(cred.rawId),
        publicKey: toB64url(publicKeyDer),
        algorithm: r.getPublicKeyAlgorithm ? r.getPublicKeyAlgorithm() : null,
        authenticatorData: toB64url(r.getAuthenticatorData()),
        clientDataJSON: toB64url(r.clientDataJSON),
      };
    } catch (err) {
      return { error: describe(err) };
    }
  };

  window.glashausPasskeyGet = async function (options) {
    try {
      if (!window.PublicKeyCredential) return { error: "Dieser Browser kann keine Passkeys" };
      const publicKey = Object.assign({}, options, {
        challenge: toBytes(options.challenge),
        allowCredentials: (options.allowCredentials || []).map((c) => ({ type: c.type, id: toBytes(c.id) })),
      });
      const assertion = await navigator.credentials.get({ publicKey });
      const r = assertion.response;
      return {
        id: toB64url(assertion.rawId),
        authenticatorData: toB64url(r.authenticatorData),
        clientDataJSON: toB64url(r.clientDataJSON),
        signature: toB64url(r.signature),
      };
    } catch (err) {
      return { error: describe(err) };
    }
  };
})();
