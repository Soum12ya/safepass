/* =========================================================
   SafePass - Browser-side Aadhaar encryption (JavaScript)
   ---------------------------------------------------------
   Aadhaar is encrypted in the browser with the Web Crypto API.
   The encrypted token is deterministic so the server can compare
   it against the value stored in the database without ever
   receiving or storing the plaintext Aadhaar number.

   Token format: ja1:<last4>:<base64url(iv + AES-GCM ciphertext)>
   ========================================================= */
(function () {
    "use strict";

    const PREFIX = "ja1:";
    const PASSPHRASE = "safepass-aadhaar-js-v1-2026";
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const TOKEN_RE = /^ja1:(\d{4}):([A-Za-z0-9_-]+)$/;

    let keyPromise = null;

    function normalizeAadhaar(value) {
        const normalized = String(value || "").trim().replace(/[\s-]/g, "");
        if (!/^\d{12}$/.test(normalized)) {
            throw new Error("Enter a valid 12-digit Aadhaar number.");
        }
        return normalized;
    }

    function bytesToBase64Url(bytes) {
        let binary = "";
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
        }
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function base64UrlToBytes(value) {
        const normalized = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
        const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
        const binary = atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    async function sha256(bytes) {
        const digest = await window.crypto.subtle.digest("SHA-256", bytes);
        return new Uint8Array(digest);
    }

    function getKey() {
        if (!keyPromise) {
            keyPromise = (async () => {
                if (!window.crypto || !window.crypto.subtle) {
                    throw new Error(
                        "Browser encryption is unavailable. Open this site over HTTPS or localhost."
                    );
                }
                const keyBytes = await sha256(encoder.encode(PASSPHRASE));
                return window.crypto.subtle.importKey(
                    "raw",
                    keyBytes,
                    { name: "AES-GCM" },
                    false,
                    ["encrypt", "decrypt"]
                );
            })();
        }
        return keyPromise;
    }

    async function encrypt(value) {
        const aadhaar = normalizeAadhaar(value);
        const key = await getKey();

        // Deterministic IV derived from the plaintext, so the same Aadhaar
        // always produces the same encrypted token for database lookups.
        const digest = await sha256(encoder.encode(aadhaar));
        const iv = digest.slice(0, 12);
        const cipherBuffer = await window.crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            key,
            encoder.encode(aadhaar)
        );

        const combined = new Uint8Array(iv.length + cipherBuffer.byteLength);
        combined.set(iv, 0);
        combined.set(new Uint8Array(cipherBuffer), iv.length);

        return PREFIX + aadhaar.slice(-4) + ":" + bytesToBase64Url(combined);
    }

    async function decrypt(token) {
        const match = TOKEN_RE.exec(String(token || "").trim());
        if (!match) {
            throw new Error("Invalid encrypted Aadhaar token.");
        }
        const combined = base64UrlToBytes(match[2]);
        if (combined.length <= 12 + 16) {
            throw new Error("Invalid encrypted Aadhaar token.");
        }
        const key = await getKey();
        const iv = combined.slice(0, 12);
        const ciphertext = combined.slice(12);
        const plainBuffer = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv },
            key,
            ciphertext
        );
        return decoder.decode(plainBuffer);
    }

    function isToken(value) {
        return TOKEN_RE.test(String(value || "").trim());
    }

    function tokenLast4(token) {
        const match = TOKEN_RE.exec(String(token || "").trim());
        return match ? match[1] : "";
    }

    function bindForm(form) {
        if (!form || form.dataset.aadhaarCryptoBound === "1") {
            return;
        }
        form.dataset.aadhaarCryptoBound = "1";

        const visible = form.querySelector('input[name="aadhaar_number"]:not([type="hidden"])');
        const hidden = form.querySelector('input[name="aadhaar_encrypted"]');
        if (!visible || !hidden) {
            return;
        }

        let pendingDigits = "";

        visible.addEventListener("input", () => {
            const digits = visible.value.replace(/[\s-]/g, "").replace(/\D/g, "").slice(0, 12);
            if (visible.value !== digits) {
                visible.value = digits;
            }
            hidden.value = "";
            pendingDigits = "";
            if (digits.length !== 12) {
                return;
            }
            pendingDigits = digits;
            encrypt(digits)
                .then((token) => {
                    if (pendingDigits === digits && visible.value === digits) {
                        hidden.value = token;
                    }
                })
                .catch(() => {});
        });

        form.addEventListener("submit", async (event) => {
            if (form.dataset.aadhaarCryptoSubmitting === "1") {
                return;
            }
            const digits = visible.value.replace(/[\s-]/g, "").replace(/\D/g, "");
            if (!digits) {
                // Keep any token already produced for this form (for example
                // after a server-side validation error). On edit forms a blank
                // field retains the existing stored token.
                return;
            }
            if (!/^\d{12}$/.test(digits)) {
                // Let normal form validation report the invalid value.
                return;
            }

            event.preventDefault();
            form.dataset.aadhaarCryptoSubmitting = "1";

            try {
                hidden.value = await encrypt(digits);
                // Plaintext must not be sent to the server.
                visible.disabled = true;
                visible.removeAttribute("required");
                window.HTMLFormElement.prototype.submit.call(form);
            } catch (error) {
                form.dataset.aadhaarCryptoSubmitting = "0";
                window.alert(error.message || "Aadhaar encryption failed.");
            }
        });
    }

    function bindAllForms() {
        document.querySelectorAll("form").forEach((form) => {
            if (form.querySelector('input[name="aadhaar_encrypted"]')) {
                bindForm(form);
            }
        });
    }

    async function decryptMarkedFields() {
        const nodes = document.querySelectorAll("[data-aadhaar-token]");
        for (const node of nodes) {
            const token = node.getAttribute("data-aadhaar-token");
            if (!token) {
                continue;
            }
            try {
                node.value = await decrypt(token);
            } catch (_) {
                // Keep the masked fallback value already rendered.
            }
        }
    }

    window.AadhaarCrypto = {
        normalizeAadhaar,
        encrypt,
        decrypt,
        isToken,
        tokenLast4,
        bindForm,
    };

    document.addEventListener("DOMContentLoaded", () => {
        bindAllForms();
        decryptMarkedFields();
    });
})();
