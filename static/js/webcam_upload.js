/**
 * Global Webcam Capture + Side Preview for every <input type="file">.
 * Converts captured frames into real File objects via DataTransfer so Django
 * receives them normally in request.FILES without any backend changes.
 */
(function () {
    "use strict";

    // Inject component styles once
    const style = document.createElement("style");
    style.textContent = `
        .wc-wrap {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            width: 100%;
            flex-wrap: wrap;
        }
        .wc-controls {
            flex: 1;
            min-width: 160px;
            display: flex;
            flex-direction: column;
            gap: 6px;
        }
        .wc-btn-row {
            display: flex;
            align-items: center;
            gap: 6px;
            flex-wrap: wrap;
        }
        .wc-cam-btn {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 4px 10px;
            border: 1px solid #07539b;
            border-radius: 5px;
            background: #eef6ff;
            color: #07539b;
            font-size: 11px;
            font-weight: 700;
            cursor: pointer;
            line-height: 1.3;
        }
        .wc-cam-btn:hover {
            background: #07539b;
            color: #ffffff;
        }
        .wc-clear-btn {
            display: inline-flex;
            align-items: center;
            padding: 4px 8px;
            border: 1px solid #fca5a5;
            border-radius: 5px;
            background: #fef2f2;
            color: #dc2626;
            font-size: 11px;
            font-weight: 700;
            cursor: pointer;
            line-height: 1.3;
        }
        .wc-preview-box {
            flex: 0 0 76px;
            height: 76px;
            border: 1px dashed #cbd5e1;
            border-radius: 6px;
            background: #f8fafc;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            position: relative;
            text-align: center;
            font-size: 10px;
            font-weight: 700;
            color: #94a3b8;
            padding: 2px;
        }
        .wc-preview-box.has-file {
            border-style: solid;
            border-color: #16a34a;
            background: #ffffff;
        }
        .wc-preview-box img {
            width: 100%;
            height: 100%;
            object-fit: cover;
            display: block;
            border-radius: 4px;
        }
        .wc-pdf-badge {
            font-size: 10px;
            font-weight: 800;
            color: #07539b;
            word-break: break-word;
            padding: 4px;
        }

        /* Webcam Modal */
        .wc-modal-backdrop {
            position: fixed;
            inset: 0;
            z-index: 99999;
            background: rgba(15, 23, 42, 0.72);
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 16px;
        }
        .wc-modal-backdrop[hidden] {
            display: none !important;
        }
        .wc-modal {
            width: 100%;
            max-width: 520px;
            background: #ffffff;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
        }
        .wc-modal-header {
            background: #f28c28;
            color: #ffffff;
            padding: 10px 14px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 13px;
            font-weight: 800;
        }
        .wc-modal-close {
            background: transparent;
            border: none;
            color: #ffffff;
            font-size: 18px;
            font-weight: 800;
            cursor: pointer;
            line-height: 1;
        }
        .wc-modal-body {
            padding: 12px 14px;
            display: flex;
            flex-direction: column;
            gap: 10px;
            align-items: center;
        }
        .wc-video {
            width: 100%;
            max-height: 340px;
            background: #0f172a;
            border-radius: 8px;
            object-fit: cover;
        }
        .wc-modal-error {
            color: #dc2626;
            font-size: 12px;
            font-weight: 700;
            text-align: center;
        }
        .wc-modal-actions {
            display: flex;
            gap: 8px;
            justify-content: center;
            flex-wrap: wrap;
            width: 100%;
        }
        .wc-action-btn {
            padding: 8px 16px;
            border-radius: 6px;
            border: none;
            font-size: 12.5px;
            font-weight: 700;
            cursor: pointer;
        }
        .wc-capture-btn { background: #15966a; color: #ffffff; }
        .wc-switch-btn  { background: #07539b; color: #ffffff; }
        .wc-cancel-btn  { background: #e2e8f0; color: #1e293b; }
    `;
    document.head.appendChild(style);

    // Build shared modal once
    const backdrop = document.createElement("div");
    backdrop.className = "wc-modal-backdrop";
    backdrop.hidden = true;
    backdrop.innerHTML = `
        <div class="wc-modal" role="dialog" aria-modal="true" aria-label="Capture photo from camera">
            <div class="wc-modal-header">
                <span>📷 Capture Photo</span>
                <button type="button" class="wc-modal-close" id="wcCloseBtn" aria-label="Close">&times;</button>
            </div>
            <div class="wc-modal-body">
                <video id="wcVideo" class="wc-video" autoplay playsinline muted></video>
                <canvas id="wcCanvas" hidden></canvas>
                <div id="wcError" class="wc-modal-error" hidden></div>
                <div class="wc-modal-actions">
                    <button type="button" class="wc-action-btn wc-capture-btn" id="wcCaptureBtn">📸 Capture</button>
                    <button type="button" class="wc-action-btn wc-switch-btn" id="wcSwitchBtn">🔄 Switch Camera</button>
                    <button type="button" class="wc-action-btn wc-cancel-btn" id="wcCancelBtn">Cancel</button>
                </div>
            </div>
        </div>
    `;
    document.body.appendChild(backdrop);

    const videoEl = backdrop.querySelector("#wcVideo");
    const canvasEl = backdrop.querySelector("#wcCanvas");
    const errorEl = backdrop.querySelector("#wcError");
    const captureBtn = backdrop.querySelector("#wcCaptureBtn");
    const switchBtn = backdrop.querySelector("#wcSwitchBtn");
    const closeBtn = backdrop.querySelector("#wcCloseBtn");
    const cancelBtn = backdrop.querySelector("#wcCancelBtn");

    let activeStream = null;
    let activeInput = null;
    let facingMode = "user";

    function stopCamera() {
        if (activeStream) {
            activeStream.getTracks().forEach((t) => t.stop());
            activeStream = null;
        }
        videoEl.srcObject = null;
    }

    function closeModal() {
        stopCamera();
        backdrop.hidden = true;
        activeInput = null;
    }

    async function startCamera() {
        stopCamera();
        errorEl.hidden = true;
        errorEl.textContent = "";

        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            errorEl.textContent = "Camera API is not available. Use localhost or HTTPS in a modern browser.";
            errorEl.hidden = false;
            return;
        }

        try {
            activeStream = await navigator.mediaDevices.getUserMedia({
                video: { facingMode: { ideal: facingMode }, width: { ideal: 1280 }, height: { ideal: 720 } },
                audio: false,
            });
            videoEl.srcObject = activeStream;
        } catch (err) {
            // Fallback to any available camera
            try {
                activeStream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
                videoEl.srcObject = activeStream;
            } catch (fallbackErr) {
                errorEl.textContent = "Unable to access camera: " + (fallbackErr.message || "Permission denied.");
                errorEl.hidden = false;
            }
        }
    }

    captureBtn.addEventListener("click", () => {
        if (!activeInput || !videoEl.videoWidth) return;

        canvasEl.width = videoEl.videoWidth;
        canvasEl.height = videoEl.videoHeight;
        const ctx = canvasEl.getContext("2d");
        ctx.drawImage(videoEl, 0, 0, canvasEl.width, canvasEl.height);

        canvasEl.toBlob(
            (blob) => {
                if (!blob) return;
                const fileName = "camera_" + Date.now() + ".jpg";
                const file = new File([blob], fileName, { type: "image/jpeg" });

                const dt = new DataTransfer();
                if (activeInput.multiple && activeInput.files) {
                    Array.from(activeInput.files).forEach((f) => dt.items.add(f));
                }
                dt.items.add(file);
                activeInput.files = dt.files;

                // Notify listeners & update side preview
                activeInput.dispatchEvent(new Event("change", { bubbles: true }));
                closeModal();
            },
            "image/jpeg",
            0.9
        );
    });

    switchBtn.addEventListener("click", () => {
        facingMode = facingMode === "user" ? "environment" : "user";
        startCamera();
    });

    closeBtn.addEventListener("click", closeModal);
    cancelBtn.addEventListener("click", closeModal);
    backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) closeModal();
    });
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && !backdrop.hidden) closeModal();
    });

    function renderPreview(fileInput, previewBox, clearBtn) {
        const files = fileInput.files;
        if (!files || !files.length) {
            previewBox.classList.remove("has-file");
            previewBox.innerHTML = "No Preview";
            clearBtn.hidden = true;
            return;
        }

        const file = files[files.length - 1];
        previewBox.classList.add("has-file");
        clearBtn.hidden = false;

        if (file.type && file.type.startsWith("image/")) {
            const reader = new FileReader();
            reader.onload = (ev) => {
                previewBox.innerHTML = `<img src="${ev.target.result}" alt="Preview">`;
            };
            reader.readAsDataURL(file);
        } else {
            previewBox.innerHTML = `<div class="wc-pdf-badge">📄 ${file.name.slice(0, 18)}</div>`;
        }
    }

    function enhanceFileInput(fileInput) {
        if (fileInput.dataset.wcEnhanced === "1" || fileInput.dataset.noCamera === "1") return;
        fileInput.dataset.wcEnhanced = "1";

        const wrap = document.createElement("div");
        wrap.className = "wc-wrap";

        const controls = document.createElement("div");
        controls.className = "wc-controls";

        const btnRow = document.createElement("div");
        btnRow.className = "wc-btn-row";

        const camBtn = document.createElement("button");
        camBtn.type = "button";
        camBtn.className = "wc-cam-btn";
        camBtn.textContent = "📷 Use Camera";

        const clearBtn = document.createElement("button");
        clearBtn.type = "button";
        clearBtn.className = "wc-clear-btn";
        clearBtn.textContent = "✖ Clear";
        clearBtn.hidden = true;

        const previewBox = document.createElement("div");
        previewBox.className = "wc-preview-box";
        previewBox.textContent = "No Preview";

        // Insert wrapper around existing input
        fileInput.parentNode.insertBefore(wrap, fileInput);
        controls.appendChild(fileInput);
        btnRow.appendChild(camBtn);
        btnRow.appendChild(clearBtn);
        controls.appendChild(btnRow);
        wrap.appendChild(controls);
        wrap.appendChild(previewBox);

        camBtn.addEventListener("click", () => {
            activeInput = fileInput;
            backdrop.hidden = false;
            startCamera();
        });

        clearBtn.addEventListener("click", () => {
            fileInput.value = "";
            renderPreview(fileInput, previewBox, clearBtn);
        });

        fileInput.addEventListener("change", () => {
            renderPreview(fileInput, previewBox, clearBtn);
        });
    }

    function initAll() {
        document.querySelectorAll('input[type="file"]').forEach(enhanceFileInput);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initAll);
    } else {
        initAll();
    }
})();