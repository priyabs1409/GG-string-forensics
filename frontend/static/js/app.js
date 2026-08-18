/* ============================================================
   STRING FORENSICS
   Application JavaScript
   ============================================================ */

"use strict";


/* ============================================================
   DOM READY
   ============================================================ */

document.addEventListener("DOMContentLoaded", function () {

    initializeMobileNavigation();
    initializeFileInput();
    initializeNavigation();
    initializeFlashMessages();
    initializeJsonReportViewer();

});


/* ============================================================
   MOBILE SIDEBAR
   ============================================================ */

function initializeMobileNavigation() {

    const menuButton =
        document.getElementById("mobileMenuButton");

    const sidebar =
        document.getElementById("sidebar");

    if (!menuButton || !sidebar) {
        return;
    }

    menuButton.addEventListener("click", function () {

        const isOpen =
            sidebar.classList.toggle("open");

        menuButton.setAttribute(
            "aria-expanded",
            isOpen ? "true" : "false"
        );

    });


    document.addEventListener("click", function (event) {

        if (window.innerWidth > 760) {
            return;
        }

        if (!sidebar.classList.contains("open")) {
            return;
        }

        const clickedInsideSidebar =
            sidebar.contains(event.target);

        const clickedMenuButton =
            menuButton.contains(event.target);

        if (
            !clickedInsideSidebar &&
            !clickedMenuButton
        ) {

            sidebar.classList.remove("open");

            menuButton.setAttribute(
                "aria-expanded",
                "false"
            );

        }

    });


    sidebar.addEventListener("click", function (event) {

        const link =
            event.target.closest("a");

        if (!link) {
            return;
        }

        sidebar.classList.remove("open");

        menuButton.setAttribute(
            "aria-expanded",
            "false"
        );

    });

}


/* ============================================================
   FILE INPUT
   ============================================================ */

function initializeFileInput() {

    const fileInput =
        document.querySelector(
            'input[type="file"]'
        );

    if (!fileInput) {
        return;
    }

    fileInput.addEventListener("change", function () {

        if (
            !fileInput.files ||
            fileInput.files.length === 0
        ) {
            return;
        }

        const selectedFile =
            fileInput.files[0];


        const fileNameElements =
            document.querySelectorAll(
                "[data-file-name]"
            );

        fileNameElements.forEach(function (element) {

            element.textContent =
                selectedFile.name;

        });


        const fileDependentButtons =
            document.querySelectorAll(
                "[data-requires-file]"
            );

        fileDependentButtons.forEach(function (button) {

            button.disabled = false;

        });

    });

}


/* ============================================================
   NAVIGATION
   ============================================================ */

function initializeNavigation() {

    const currentPath =
        window.location.pathname.replace(
            /\/+$/,
            ""
        ) || "/";

    const navigationLinks =
        document.querySelectorAll(
            ".nav-item[href], .footer-links a[href]"
        );


    navigationLinks.forEach(function (link) {

        const href =
            link.getAttribute("href");

        if (!href) {
            return;
        }


        if (
            href.startsWith("http://") ||
            href.startsWith("https://") ||
            href.startsWith("#")
        ) {
            return;
        }


        let linkPath;

        try {

            linkPath =
                new URL(
                    href,
                    window.location.origin
                ).pathname.replace(
                    /\/+$/,
                    ""
                ) || "/";

        } catch (error) {

            return;

        }


        if (
            link.classList.contains("nav-item") &&
            linkPath === currentPath
        ) {

            link.classList.add("active");

            link.setAttribute(
                "aria-current",
                "page"
            );

        }

    });

}


/* ============================================================
   FLASH MESSAGES
   ============================================================ */

function initializeFlashMessages() {

    const flashMessages =
        document.querySelectorAll(
            ".flash-message"
        );

    if (!flashMessages.length) {
        return;
    }


    flashMessages.forEach(function (message) {

        window.setTimeout(function () {

            message.classList.add(
                "flash-hide"
            );

            window.setTimeout(function () {

                if (message.parentNode) {

                    message.parentNode.removeChild(
                        message
                    );

                }

            }, 300);

        }, 5000);

    });

}


/* ============================================================
   JSON REPORT VIEWER
   ============================================================ */

function initializeJsonReportViewer() {

    const jsonReportLinks =
        document.querySelectorAll(
            "[data-json-report]"
        );

    if (!jsonReportLinks.length) {
        return;
    }


    createJsonReportModal();


    jsonReportLinks.forEach(function (link) {

        link.addEventListener(
            "click",
            function (event) {

                event.preventDefault();

                const reportUrl =
                    link.getAttribute(
                        "data-report-url"
                    );

                if (!reportUrl) {
                    return;
                }

                openJsonReportModal(
                    reportUrl
                );

            }
        );

    });

}


/* ============================================================
   CREATE JSON MODAL
   ============================================================ */

function createJsonReportModal() {

    if (
        document.getElementById(
            "jsonReportModal"
        )
    ) {
        return;
    }


    const modal =
        document.createElement("div");

    modal.id =
        "jsonReportModal";

    modal.className =
        "json-report-modal";

    modal.setAttribute(
        "aria-hidden",
        "true"
    );


    modal.innerHTML = `
        <div
            class="json-report-modal-backdrop"
            data-json-modal-close
        ></div>

        <div
            class="json-report-modal-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="jsonReportModalTitle"
        >

            <div class="json-report-modal-header">

                <div>
                    <div
                        class="json-report-modal-eyebrow"
                    >
                        FORENSIC EVIDENCE
                    </div>

                    <h2
                        id="jsonReportModalTitle"
                    >
                        JSON Report
                    </h2>
                </div>

                <button
                    type="button"
                    class="json-report-modal-close"
                    aria-label="Close JSON report"
                    data-json-modal-close
                >
                    ×
                </button>

            </div>


            <div
                class="json-report-modal-status"
                id="jsonReportModalStatus"
            >
                Loading report...
            </div>


            <div class="json-report-modal-body">

                <pre
                    id="jsonReportContent"
                    class="json-report-content"
                ></pre>

            </div>


            <div class="json-report-modal-footer">

                <button
                    type="button"
                    class="report-secondary-button"
                    data-json-modal-close
                >
                    Close
                </button>

            </div>

        </div>
    `;


    document.body.appendChild(modal);


    const closeButtons =
        modal.querySelectorAll(
            "[data-json-modal-close]"
        );


    closeButtons.forEach(function (button) {

        button.addEventListener(
            "click",
            function () {

                closeJsonReportModal();

            }
        );

    });


    document.addEventListener(
        "keydown",
        function (event) {

            if (event.key !== "Escape") {
                return;
            }

            const activeModal =
                document.getElementById(
                    "jsonReportModal"
                );

            if (
                activeModal &&
                activeModal.getAttribute(
                    "aria-hidden"
                ) === "false"
            ) {

                closeJsonReportModal();

            }

        }
    );

}


/* ============================================================
   OPEN JSON REPORT MODAL
   ============================================================ */

async function openJsonReportModal(
    reportUrl
) {

    const modal =
        document.getElementById(
            "jsonReportModal"
        );

    const content =
        document.getElementById(
            "jsonReportContent"
        );

    const status =
        document.getElementById(
            "jsonReportModalStatus"
        );


    if (
        !modal ||
        !content ||
        !status
    ) {
        return;
    }


    modal.setAttribute(
        "aria-hidden",
        "false"
    );

    modal.classList.add(
        "is-open"
    );


    document.body.classList.add(
        "json-modal-open"
    );


    content.textContent =
        "";

    status.textContent =
        "Loading report...";

    status.className =
        "json-report-modal-status";


    try {

        const response =
            await fetch(
                reportUrl,
                {
                    method: "GET",
                    headers: {
                        "Accept":
                            "application/json"
                    }
                }
            );


        if (!response.ok) {

            throw new Error(
                "Unable to load report. HTTP " +
                response.status
            );

        }


        const data =
            await response.json();


        content.textContent =
            JSON.stringify(
                data,
                null,
                4
            );


        status.textContent =
            "JSON report loaded successfully.";

        status.classList.add(
            "success"
        );


    } catch (error) {

        console.error(
            "JSON report viewer error:",
            error
        );


        content.textContent =
            "Unable to load JSON report.\n\n" +
            error.message;


        status.textContent =
            "Unable to load report.";

        status.classList.add(
            "error"
        );

    }

}


/* ============================================================
   CLOSE JSON REPORT MODAL
   ============================================================ */

function closeJsonReportModal() {

    const modal =
        document.getElementById(
            "jsonReportModal"
        );

    if (!modal) {
        return;
    }


    modal.classList.remove(
        "is-open"
    );

    modal.setAttribute(
        "aria-hidden",
        "true"
    );


    document.body.classList.remove(
        "json-modal-open"
    );

}


/* ============================================================
   PAGE TRANSITION
   ============================================================ */

window.addEventListener(
    "pageshow",
    function () {

        document.documentElement.classList.add(
            "app-ready"
        );

    }
);


/* ============================================================
   PREVENT DOUBLE FORM SUBMISSION
   ============================================================ */

document.addEventListener(
    "submit",
    function (event) {

        const form =
            event.target;

        if (!(form instanceof HTMLFormElement)) {
            return;
        }


        if (
            form.hasAttribute(
                "data-prevent-double-submit"
            )
        ) {

            if (
                form.dataset.submitting ===
                "true"
            ) {

                event.preventDefault();

                return;

            }


            form.dataset.submitting =
                "true";


            const submitButtons =
                form.querySelectorAll(
                    'button[type="submit"], input[type="submit"]'
                );


            submitButtons.forEach(
                function (button) {

                    button.disabled =
                        true;

                }
            );

        }

    }
);


/* ============================================================
   CONFIRM ACTIONS
   ============================================================ */

document.addEventListener(
    "click",
    function (event) {

        const element =
            event.target.closest(
                "[data-confirm]"
            );

        if (!element) {
            return;
        }


        const message =
            element.getAttribute(
                "data-confirm"
            );

        if (!message) {
            return;
        }


        const confirmed =
            window.confirm(
                message
            );


        if (!confirmed) {

            event.preventDefault();

        }

    }
);


/* ============================================================
   KEYBOARD ACCESSIBILITY
   ============================================================ */

document.addEventListener(
    "keydown",
    function (event) {

        if (event.key !== "Escape") {
            return;
        }


        const sidebar =
            document.getElementById(
                "sidebar"
            );

        const menuButton =
            document.getElementById(
                "mobileMenuButton"
            );


        if (!sidebar) {
            return;
        }


        sidebar.classList.remove(
            "open"
        );


        if (menuButton) {

            menuButton.setAttribute(
                "aria-expanded",
                "false"
            );

        }

    }
);


/* ============================================================
   WINDOW RESIZE
   ============================================================ */

window.addEventListener(
    "resize",
    function () {

        if (window.innerWidth > 760) {

            const sidebar =
                document.getElementById(
                    "sidebar"
                );

            const menuButton =
                document.getElementById(
                    "mobileMenuButton"
                );


            if (sidebar) {

                sidebar.classList.remove(
                    "open"
                );

            }


            if (menuButton) {

                menuButton.setAttribute(
                    "aria-expanded",
                    "false"
                );

            }

        }

    }
);