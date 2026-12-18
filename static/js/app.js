/* =========================================================
   SafePass - Shared application JavaScript
   ========================================================= */

document.addEventListener("DOMContentLoaded", () => {
    // Keep OTP input numeric and limit it to six digits.
    const otpInput = document.querySelector('input[name="otp"]');

    if (otpInput) {
        otpInput.inputMode = "numeric";
        otpInput.maxLength = 6;

        otpInput.addEventListener("input", () => {
            otpInput.value = otpInput.value.replace(/\D/g, "").slice(0, 6);
        });
    }
});

/* Reset Admin content to the top on every page load / history restore. */
(() => {
    function resetAdminScroll() {
        const workspace = document.querySelector(
            "body.admin-shell-body .admin-main"
        );

        if (workspace) {
            workspace.scrollTop = 0;
            workspace.scrollLeft = 0;
        }

        window.scrollTo(0, 0);
    }

    document.addEventListener("DOMContentLoaded", () => {
        window.requestAnimationFrame(resetAdminScroll);
    });

    // Also handles pages restored from the browser back-forward cache.
    window.addEventListener("pageshow", () => {
        window.requestAnimationFrame(resetAdminScroll);
    });
})();