/**
 * Shared client-side validation helpers for mandatory fields.
 *
 * Forms using this helper should set `novalidate` so the browser does not
 * silently block submission with a native bubble. The forms then call
 * `SafePassValidation.validate(...)` before moving to the next step or
 * submitting, and show a clear message listing the missing fields.
 */
(function () {
    "use strict";

    var style = document.createElement("style");
    style.textContent = `
        .is-invalid-field {
            outline: 2px solid #dc2626 !important;
            outline-offset: 1px !important;
        }
        .has-field-error > label {
            color: #b91c1c !important;
        }
    `;
    document.head.appendChild(style);

    function cleanLabel(text) {
        return String(text || "")
            .replace(/\*/g, "")
            .replace(/\s+/g, " ")
            .trim()
            .replace(/[:：]$/, "");
    }

    function escapeSelector(value) {
        if (window.CSS && typeof window.CSS.escape === "function") {
            return window.CSS.escape(value);
        }
        return String(value).replace(/["\\]/g, "\\$&");
    }

    function getLabel(field) {
        if (field.id) {
            var label = document.querySelector(
                'label[for="' + escapeSelector(field.id) + '"]'
            );
            if (label) return cleanLabel(label.textContent);
        }
        var group = field.closest(".apply-field, .ef-field, .form-field");
        if (group) {
            var groupLabel = group.querySelector("label");
            if (groupLabel) return cleanLabel(groupLabel.textContent);
        }
        return cleanLabel(
            field.getAttribute("aria-label") ||
            field.getAttribute("placeholder") ||
            field.name ||
            "This field"
        );
    }

    function isVisible(field) {
        if (!field || field.disabled || field.type === "hidden") return false;
        if (field.hidden) return false;
        if (field.closest("[hidden]")) return false;
        var computed = window.getComputedStyle(field);
        return computed.display !== "none" && computed.visibility !== "hidden";
    }

    function isMissing(field) {
        if (field.type === "file") {
            return !field.files || field.files.length === 0;
        }
        if (field.type === "checkbox") {
            return !field.checked;
        }
        if (field.type === "radio") {
            if (!field.name) return !field.checked;
            return !document.querySelector(
                'input[type="radio"][name="' + escapeSelector(field.name) + '"]:checked'
            );
        }
        return String(field.value || "").trim() === "";
    }

    function clearFieldState(field) {
        if (!field) return;
        field.classList.remove("is-invalid-field");
        field.removeAttribute("aria-invalid");
        var group = field.closest(".apply-field, .ef-field, .form-field");
        if (group && !group.querySelector(".is-invalid-field")) {
            group.classList.remove("has-field-error");
        }
    }

    function markFieldState(field) {
        if (!field) return;
        field.classList.add("is-invalid-field");
        field.setAttribute("aria-invalid", "true");
        var group = field.closest(".apply-field, .ef-field, .form-field");
        if (group) group.classList.add("has-field-error");
    }

    function validate(container, options) {
        var opts = options || {};
        var root = container || document;
        var includeHidden = !!opts.includeHidden;

        var fields = Array.prototype.slice
            .call(root.querySelectorAll("input, select, textarea"))
            .filter(function (field) {
                if (field.disabled || field.type === "hidden") return false;
                if (field.dataset.validationSkip === "true") return false;
                var manualRequired =
                    field.dataset.required === "true" ||
                    field.dataset.required === "1" ||
                    field.getAttribute("aria-required") === "true";
                if (!field.required && !manualRequired) return false;
                if (!includeHidden && !isVisible(field)) return false;
                return true;
            });

        var missing = [];
        var invalid = [];
        fields.forEach(function (field) {
            clearFieldState(field);
            if (isMissing(field)) {
                missing.push(field);
            } else if (typeof field.checkValidity === "function" && !field.checkValidity()) {
                invalid.push(field);
            }
        });

        missing.concat(invalid).forEach(markFieldState);

        var first = missing[0] || invalid[0] || null;
        var labels = [];
        missing.concat(invalid).forEach(function (field) {
            var label = getLabel(field);
            if (labels.indexOf(label) === -1) labels.push(label);
        });

        return {
            valid: !first,
            missing: missing,
            invalid: invalid,
            first: first,
            labels: labels
        };
    }

    function describe(result) {
        if (!result || result.valid) return "";
        var labels = result.labels.slice(0, 4).join(", ");
        var extra = result.labels.length > 4
            ? " and " + (result.labels.length - 4) + " more"
            : "";
        return "Please complete the mandatory field(s): " + labels + extra + ".";
    }

    function showMessage(element, message) {
        if (!element) return;
        element.textContent = message || "";
        element.hidden = !message;
    }

    function focusField(field) {
        if (!field) return;
        if (typeof field.scrollIntoView === "function") {
            field.scrollIntoView({ behavior: "smooth", block: "center" });
        }
        if (typeof field.focus === "function") {
            try {
                field.focus({ preventScroll: true });
            } catch (_) {
                field.focus();
            }
        }
    }

    document.addEventListener("input", function (event) {
        if (event.target && event.target.classList &&
            event.target.classList.contains("is-invalid-field")) {
            clearFieldState(event.target);
        }
    });
    document.addEventListener("change", function (event) {
        if (event.target && event.target.classList &&
            event.target.classList.contains("is-invalid-field")) {
            clearFieldState(event.target);
        }
    });

    window.SafePassValidation = {
        validate: validate,
        describe: describe,
        showMessage: showMessage,
        focusField: focusField,
        getLabel: getLabel,
        clearFieldState: clearFieldState
    };
})();
