/* HTTPS Demo's resources. Every word in the window and every failure message is here. */
#include "Processes.r"
#include "Menus.r"
#include "Dialogs.r"
#include "MacTypes.r"

resource 'STR#' (128, "Window") {
    {
        "HTTPS Demo",
        "Offload Log",
        "Address:",
        "Get",
        "Find the address",
        "Connect",
        "Handshake",
        "Send",
        "Receive",
        "^0 ms",
        "working",
        "failed",
        "Agreed: ^0, ^1, ^2",
        "Signed by: ^0",
        "Certificate for: ^0",
        "Done. The server answered.",
        "No Offload Manager is installed.",
        "No offload device is available.",
        "MacTCP isn\$D5t available.",
        "The address lookup failed. The error was ^0.",
        "The connection failed. The error was ^0.",
        "The network failed. The error was ^0.",
        "The response was cut short.",
        "The log is saved as ^0.",
        "The log couldn\$D5t be saved. The error was ^0.",
        "google.com",
        "Done. The page was longer than the window holds, so the end was dropped.",
        "Starting.",
        "One of the checks failed.",
        "The page is shorter than the server said. It may be cut short.",
        "Done. The server closed without close_notify and gave no length, so the end can\$D5t be checked.",
        "Opening MacTCP. This can take several seconds."
    }
};

resource 'STR#' (129, "Failures") {
    {
        "The server sent a damaged record.",
        "The server sent a damaged ^0 message.",
        "The server sent a ^0 where the handshake doesn\$D5t allow one.",
        "The server ended the connection with the alert ^0.",
        "The server doesn\$D5t speak TLS 1.3.",
        "The server chose a cipher suite that the program didn\$D5t offer.",
        "The server chose a key exchange that the program didn\$D5t offer.",
        "The server\$D5s hello didn\$D5t repeat the session ID.",
        "The server asked for a different key exchange. The program offers only X25519MLKEM768, so it stops.",
        "The server\$D5s handshake is bigger than this program takes.",
        "A record from the server failed its integrity check.",
        "The server sent no certificate.",
        "Certificate ^0 from the server is damaged.",
        "The server\$D5s certificate has no host names.",
        "The certificate isn\$D5t for ^0. The host name doesn\$D5t match.",
        "The server\$D5s certificate has a key that the program can\$D5t use.",
        "The certificate for ^0 has expired.",
        "The certificate for ^0 isn\$D5t valid yet.",
        "The certificate for ^0 signs another certificate but isn\$D5t marked as a CA.",
        "The certificate for ^0 breaks its path length limit.",
        "The chain doesn\$D5t end at a root this program trusts. The top certificate was issued by ^0.",
        "The certificate for ^0 uses a signature algorithm the program can\$D5t check.",
        "The key that signed the certificate for ^0 is not one the program can use.",
        "The signature on the certificate for ^0 is not valid.",
        "The server\$D5s CertificateVerify signature is not valid.",
        "The server\$D5s Finished message is wrong.",
        "The offload device reported an error. The error was ^0.",
        "The server asked to change its keys, which the program can\$D5t do.",
        "The server asked for a client certificate, and the program has none.",
        "The server signed with an algorithm the program didn\$D5t offer.",
        "The server closed the connection during the handshake.",
        "The request is too long."
    }
};

resource 'MBAR' (128) { { 128, 129 } };

resource 'MENU' (128) {
    128, textMenuProc, 0x7FFFFFFD, enabled, "\0x14",
    {
        "About HTTPS Demo\$C9", noIcon, noKey, noMark, plain;
        "-", noIcon, noKey, noMark, plain
    }
};

resource 'MENU' (129) {
    129, textMenuProc, allEnabled, enabled, "File",
    {
        "Show Log", noIcon, "L", noMark, plain;
        "Save Log", noIcon, "S", noMark, plain;
        "-", noIcon, noKey, noMark, plain;
        "Quit", noIcon, "Q", noMark, plain
    }
};

/* Centered on a 512 by 342 screen, since System 6 doesn't center alerts */
resource 'ALRT' (128, "About") {
    {70, 96, 200, 416}, 128,
    { OK, visible, silent; OK, visible, silent; OK, visible, silent; OK, visible, silent },
    centerMainScreen
};

resource 'DITL' (128) {
    {
        {98, 240, 118, 306}, Button { enabled, "OK" },
        {12, 72, 88, 306}, StaticText { disabled,
            "HTTPS Demo gets a page over TLS 1.3. The offload device does all the cryptography. The Mac does the networking and the protocol." }
    }
};

resource 'SIZE' (-1) {
    reserved, acceptSuspendResumeEvents, reserved, canBackground, doesActivateOnFGSwitch,
    backgroundAndForeground, dontGetFrontClicks, ignoreChildDiedEvents, is32BitCompatible,
    notHighLevelEventAware, onlyLocalHLEvents, notStationeryAware, dontUseTextEditServices,
    reserved, reserved, reserved,
    400 * 1024,
    300 * 1024
};
