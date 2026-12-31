/* OmTls's resources. Every string it shows is here. */
#include "Processes.r"
#include "Menus.r"
#include "Dialogs.r"
#include "MacTypes.r"

resource 'STR#' (128, "Strings") {
    {
        "OmTls",
        "Device: ^0, SCSI ID ^1",
        "Timing the ^0.",
        "setup calls",
        "TLS 1.3 handshake",
        "TLS 1.0 handshake",
        "Setup in ms: open a context ^0, create a stream ^1, find the functions ^2",
        "^0: ^1 ms, timed ^2 times",
        "  Parts in ms: ^0, ^1, ^2, ^3",
        "  Device ^0 ms, bus ^1 ms, other ^2 ms, ^3 SCSI commands",
        "Done. The results are in ^0.",
        "The results couldn\$D5t be saved. The error was ^0.",
        "No Offload Manager is installed.",
        "No offload device is available.",
        "The device couldn\$D5t open a context. The error was ^0.",
        "A call to the device failed. The error was ^0."
    }
};

resource 'MBAR' (128) { { 128, 129 } };

resource 'MENU' (128) {
    128, textMenuProc, 0x7FFFFFFD, enabled, "\0x14",
    {
        "About OmTls\$C9", noIcon, noKey, noMark, plain;
        "-", noIcon, noKey, noMark, plain
    }
};

resource 'MENU' (129) {
    129, textMenuProc, allEnabled, enabled, "File",
    {
        "Quit", noIcon, "Q", noMark, plain
    }
};

/* Centered on a 512 by 342 screen, since System 6 doesn't center alerts */
resource 'ALRT' (128, "About") {
    {70, 96, 190, 416}, 128,
    { OK, visible, silent; OK, visible, silent; OK, visible, silent; OK, visible, silent },
    centerMainScreen
};

resource 'DITL' (128) {
    {
        {88, 240, 108, 306}, Button { enabled, "OK" },
        {12, 72, 78, 306}, StaticText { disabled,
            "OmTls times the cryptography of a TLS 1.3 handshake and a TLS 1.0 handshake through an Offload device. There is no network, so it plays the server with fixed data." }
    }
};

resource 'SIZE' (-1) {
    reserved, acceptSuspendResumeEvents, reserved, canBackground, doesActivateOnFGSwitch,
    backgroundAndForeground, dontGetFrontClicks, ignoreChildDiedEvents, is32BitCompatible,
    notHighLevelEventAware, onlyLocalHLEvents, notStationeryAware, dontUseTextEditServices,
    reserved, reserved, reserved,
    256 * 1024,
    192 * 1024
};
