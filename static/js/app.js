document.addEventListener('DOMContentLoaded',()=>{const otp=document.querySelector('input[name="otp"]');if(otp){otp.inputMode='numeric';otp.maxLength=6;otp.addEventListener('input',()=>otp.value=otp.value.replace(/\D/g,'').slice(0,6));}});


/* Reset Admin content to the top on every page load */
(function () {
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

    document.addEventListener("DOMContentLoaded", resetAdminScroll);
    window.addEventListener("pageshow", resetAdminScroll);
})();
