(function () {
  "use strict";

  var ORIGIN_HELP_TEXT =
    "Passkeys cannot be used from this address because the browser origin does not match auth.passkeys.rp_id / auth.passkeys.rp_origins or the connection is not HTTPS. Passkeys require HTTPS (or http://localhost / http://127.0.0.1 for local testing). Check auth.passkeys.rp_id and auth.passkeys.rp_origins in your config and see docs/reverse-proxy.md for HTTPS reverse proxy setup.";

  function base64urlToUint8Array(value) {
    if (typeof value !== "string") {
      throw new Error("Expected base64url string");
    }
    var b64 = value.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    var pad = (4 - (b64.length % 4)) % 4;
    if (pad > 0) {
      b64 += "===".slice(0, pad);
    }
    var binary = window.atob(b64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bufferToBase64url(input) {
    if (!input) {
      return "";
    }
    var bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    var chunkSize = 0x8000;
    var parts = [];
    for (var i = 0; i < bytes.length; i += chunkSize) {
      var slice = bytes.subarray(i, i + chunkSize);
      parts.push(String.fromCharCode.apply(null, slice));
    }
    return window
      .btoa(parts.join(""))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }

  function showStatus(el, message, toneClass, reverseProxyURL) {
    if (!el) {
      return;
    }
    el.className = "notice " + (toneClass || "tone-crit");
    el.textContent = "";

    var p = document.createElement("p");
    p.className = "notice-text";
    p.textContent = message;
    el.appendChild(p);

    if (reverseProxyURL) {
      var linkRow = document.createElement("p");
      linkRow.className = "notice-link-row";
      var a = document.createElement("a");
      a.href = reverseProxyURL;
      a.rel = "noopener noreferrer";
      a.textContent = "Open docs/reverse-proxy.md";
      linkRow.appendChild(a);
      el.appendChild(linkRow);
    }

    el.hidden = false;
  }

  function hideStatus(el) {
    if (!el) {
      return;
    }
    el.hidden = true;
    el.textContent = "";
  }

  function postJSON(url, csrfToken, payload) {
    return window
      .fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrfToken || ""
        },
        body: JSON.stringify(payload || {})
      })
      .then(function (resp) {
        return resp
          .json()
          .catch(function () {
            return {};
          })
          .then(function (data) {
            return { ok: resp.ok, status: resp.status, data: data };
          });
      });
  }

  function checkBrowserSupport(statusEl, reverseProxyURL) {
    if (window.isSecureContext === false) {
      showStatus(statusEl, ORIGIN_HELP_TEXT, "tone-warn", reverseProxyURL);
      return false;
    }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showStatus(
        statusEl,
        "Passkeys (WebAuthn) are not supported in this browser or context. Passkeys require HTTPS or localhost.",
        "tone-warn",
        reverseProxyURL
      );
      return false;
    }
    return true;
  }

  function formatWebAuthnError(err) {
    if (!err || typeof err !== "object") {
      return { message: "Passkey operation failed. Please try again.", showProxyLink: false };
    }
    switch (err.name) {
      case "NotAllowedError":
        return {
          message: "Passkey prompt was cancelled or timed out. Try again.",
          showProxyLink: false
        };
      case "InvalidStateError":
        return {
          message: "This authenticator is already registered for your account.",
          showProxyLink: false
        };
      case "SecurityError":
        return {
          message: ORIGIN_HELP_TEXT,
          showProxyLink: true
        };
      default:
        return {
          message: "Passkey operation failed. Please try again.",
          showProxyLink: false
        };
    }
  }

  function prepareAssertionOptions(rawPublicKey) {
    var opts = Object.assign({}, rawPublicKey);
    opts.challenge = base64urlToUint8Array(rawPublicKey.challenge);
    if (Array.isArray(rawPublicKey.allowCredentials)) {
      opts.allowCredentials = rawPublicKey.allowCredentials.map(function (item) {
        return Object.assign({}, item, {
          id: base64urlToUint8Array(item.id)
        });
      });
    }
    return opts;
  }

  function prepareCreationOptions(rawPublicKey) {
    var opts = Object.assign({}, rawPublicKey);
    opts.challenge = base64urlToUint8Array(rawPublicKey.challenge);
    if (rawPublicKey.user) {
      opts.user = Object.assign({}, rawPublicKey.user, {
        id: base64urlToUint8Array(rawPublicKey.user.id)
      });
    }
    if (Array.isArray(rawPublicKey.excludeCredentials)) {
      opts.excludeCredentials = rawPublicKey.excludeCredentials.map(function (item) {
        return Object.assign({}, item, {
          id: base64urlToUint8Array(item.id)
        });
      });
    }
    return opts;
  }

  function initPasskeyLogin() {
    var section = document.getElementById("passkey-login-section");
    var btn = document.getElementById("passkey-login-btn");
    var statusEl = document.getElementById("passkey-status");
    if (!section || !btn) {
      return;
    }

    var csrfToken = section.getAttribute("data-csrf-token") || "";
    var reverseProxyURL = section.getAttribute("data-reverse-proxy-url") || "";
    var busy = false;

    btn.addEventListener("click", function () {
      if (busy) {
        return;
      }
      hideStatus(statusEl);
      if (!checkBrowserSupport(statusEl, reverseProxyURL)) {
        return;
      }

      busy = true;
      btn.disabled = true;
      btn.textContent = "Waiting for passkey...";

      postJSON("/login/passkey/begin", csrfToken, {})
        .then(function (res) {
          if (!res.ok) {
            var showLink = res.data && res.data.code === "origin_mismatch";
            showStatus(
              statusEl,
              (res.data && res.data.error) || "Could not start passkey sign-in.",
              showLink ? "tone-warn" : "tone-crit",
              showLink ? reverseProxyURL : ""
            );
            return null;
          }
          var challengeToken = res.data.challenge_token;
          var publicKey = prepareAssertionOptions(res.data.options.publicKey);
          return navigator.credentials.get({ publicKey: publicKey }).then(function (cred) {
            if (!cred) {
              throw { name: "NotAllowedError" };
            }
            var payload = {
              challenge_token: challengeToken,
              credential: {
                id: cred.id,
                rawId: bufferToBase64url(cred.rawId),
                type: cred.type,
                response: {
                  authenticatorData: bufferToBase64url(cred.response.authenticatorData),
                  clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
                  signature: bufferToBase64url(cred.response.signature),
                  userHandle: cred.response.userHandle
                    ? bufferToBase64url(cred.response.userHandle)
                    : ""
                }
              }
            };
            if (cred.authenticatorAttachment) {
              payload.credential.authenticatorAttachment = cred.authenticatorAttachment;
            }
            return postJSON("/login/passkey/finish", csrfToken, payload);
          });
        })
        .then(function (finRes) {
          if (!finRes) {
            return;
          }
          if (!finRes.ok) {
            var showLink = finRes.data && finRes.data.code === "origin_mismatch";
            showStatus(
              statusEl,
              (finRes.data && finRes.data.error) || "Passkey sign-in failed.",
              showLink ? "tone-warn" : "tone-crit",
              showLink ? reverseProxyURL : ""
            );
            return;
          }
          window.location.assign((finRes.data && finRes.data.redirect) || "/");
        })
        .catch(function (err) {
          var formatted = formatWebAuthnError(err);
          showStatus(
            statusEl,
            formatted.message,
            formatted.showProxyLink ? "tone-warn" : "tone-crit",
            formatted.showProxyLink ? reverseProxyURL : ""
          );
        })
        .finally(function () {
          busy = false;
          btn.disabled = false;
          btn.textContent = "Sign in with a passkey";
        });
    });
  }

  function initPasskeyRegister() {
    var section = document.getElementById("passkey-register-section");
    var form = document.getElementById("passkey-register-form");
    var btn = document.getElementById("passkey-register-btn");
    var nameInput = document.getElementById("passkey-name");
    var passwordInput = document.getElementById("passkey-reauth-password");
    var totpInput = document.getElementById("passkey-reauth-totp");
    var statusEl = document.getElementById("passkey-status");
    if (!section || !form || !btn) {
      return;
    }

    var csrfToken = section.getAttribute("data-csrf-token") || "";
    var reverseProxyURL = section.getAttribute("data-reverse-proxy-url") || "";
    var busy = false;

    form.addEventListener("submit", function (evt) {
      evt.preventDefault();
      if (busy) {
        return;
      }
      hideStatus(statusEl);
      if (!checkBrowserSupport(statusEl, reverseProxyURL)) {
        return;
      }

      var passkeyName = nameInput ? nameInput.value.trim() : "";
      var beginPayload = {};
      if (passwordInput && passwordInput.value) {
        beginPayload.password = passwordInput.value;
      }
      if (totpInput && totpInput.value.trim()) {
        beginPayload.totp_code = totpInput.value.trim();
      }
      busy = true;
      btn.disabled = true;
      btn.textContent = "Waiting for passkey...";

      postJSON("/account/passkeys/register/begin", csrfToken, beginPayload)
        .then(function (res) {
          if (!res.ok) {
            if (res.status === 401 && (!res.data || res.data.code !== "reauth_required")) {
              window.location.assign("/login");
              return null;
            }
            var showLink = res.data && res.data.code === "origin_mismatch";
            showStatus(
              statusEl,
              (res.data && res.data.error) || "Could not start passkey registration.",
              showLink ? "tone-warn" : "tone-crit",
              showLink ? reverseProxyURL : ""
            );
            return null;
          }
          var challengeToken = res.data.challenge_token;
          var publicKey = prepareCreationOptions(res.data.options.publicKey);
          return navigator.credentials.create({ publicKey: publicKey }).then(function (cred) {
            if (!cred) {
              throw { name: "NotAllowedError" };
            }
            var transports = [];
            if (typeof cred.response.getTransports === "function") {
              try {
                transports = cred.response.getTransports() || [];
              } catch (_) {
                transports = [];
              }
            }
            var payload = {
              challenge_token: challengeToken,
              name: passkeyName,
              credential: {
                id: cred.id,
                rawId: bufferToBase64url(cred.rawId),
                type: cred.type,
                response: {
                  attestationObject: bufferToBase64url(cred.response.attestationObject),
                  clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
                  transports: transports
                }
              }
            };
            if (cred.authenticatorAttachment) {
              payload.credential.authenticatorAttachment = cred.authenticatorAttachment;
            }
            return postJSON("/account/passkeys/register/finish", csrfToken, payload);
          });
        })
        .then(function (finRes) {
          if (!finRes) {
            return;
          }
          if (!finRes.ok) {
            var showLink = finRes.data && finRes.data.code === "origin_mismatch";
            showStatus(
              statusEl,
              (finRes.data && finRes.data.error) || "Passkey registration failed.",
              showLink ? "tone-warn" : "tone-crit",
              showLink ? reverseProxyURL : ""
            );
            return;
          }
          window.location.assign("/account?notice=passkey_added");
        })
        .catch(function (err) {
          var formatted = formatWebAuthnError(err);
          showStatus(
            statusEl,
            formatted.message,
            formatted.showProxyLink ? "tone-warn" : "tone-crit",
            formatted.showProxyLink ? reverseProxyURL : ""
          );
        })
        .finally(function () {
          busy = false;
          btn.disabled = false;
          btn.textContent = "Add passkey";
        });
    });
  }

  function initPasskeyReauth() {
    var section = document.getElementById("passkey-reauth-section");
    var btn = document.getElementById("passkey-reauth-btn");
    var statusEl = document.getElementById("passkey-reauth-status");
    if (!section || !btn) {
      return;
    }

    var csrfToken = section.getAttribute("data-csrf-token") || "";
    var reverseProxyURL = section.getAttribute("data-reverse-proxy-url") || "";
    var busy = false;

    btn.addEventListener("click", function () {
      if (busy) {
        return;
      }
      hideStatus(statusEl);
      if (!checkBrowserSupport(statusEl, reverseProxyURL)) {
        return;
      }

      busy = true;
      btn.disabled = true;
      btn.textContent = "Waiting for passkey...";

      postJSON("/account/reauth/passkey/begin", csrfToken, {})
        .then(function (res) {
          if (!res.ok) {
            var showLink = res.data && res.data.code === "origin_mismatch";
            showStatus(
              statusEl,
              (res.data && res.data.error) || "Could not start passkey verification.",
              showLink ? "tone-warn" : "tone-crit",
              showLink ? reverseProxyURL : ""
            );
            return null;
          }
          var challengeToken = res.data.challenge_token;
          var publicKey = prepareAssertionOptions(res.data.options.publicKey);
          return navigator.credentials.get({ publicKey: publicKey }).then(function (cred) {
            if (!cred) {
              throw { name: "NotAllowedError" };
            }
            var payload = {
              challenge_token: challengeToken,
              credential: {
                id: cred.id,
                rawId: bufferToBase64url(cred.rawId),
                type: cred.type,
                response: {
                  authenticatorData: bufferToBase64url(cred.response.authenticatorData),
                  clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
                  signature: bufferToBase64url(cred.response.signature),
                  userHandle: cred.response.userHandle
                    ? bufferToBase64url(cred.response.userHandle)
                    : ""
                }
              }
            };
            return postJSON("/account/reauth/passkey/finish", csrfToken, payload);
          });
        })
        .then(function (finRes) {
          if (!finRes) {
            return;
          }
          if (!finRes.ok) {
            var showLink = finRes.data && finRes.data.code === "origin_mismatch";
            showStatus(
              statusEl,
              (finRes.data && finRes.data.error) || "Passkey verification failed.",
              showLink ? "tone-warn" : "tone-crit",
              showLink ? reverseProxyURL : ""
            );
            return;
          }
          window.location.assign("/account?notice=reauth_verified");
        })
        .catch(function (err) {
          var formatted = formatWebAuthnError(err);
          showStatus(
            statusEl,
            formatted.message,
            formatted.showProxyLink ? "tone-warn" : "tone-crit",
            formatted.showProxyLink ? reverseProxyURL : ""
          );
        })
        .finally(function () {
          busy = false;
          btn.disabled = false;
          btn.textContent = "Verify with existing passkey";
        });
    });
  }

  initPasskeyLogin();
  initPasskeyRegister();
  initPasskeyReauth();
})();
