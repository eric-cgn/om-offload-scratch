/* SHA-256 Demo's resources. Every string it shows is here. */
#include "Processes.r"
#include "Menus.r"
#include "Dialogs.r"
#include "MacTypes.r"

resource 'STR#' (128, "Strings") {
    {
        "Type some text to hash, or choose a file.",
        "Hash Text",
        "Hash File\$C9",
        "SHA-256 of the text:",
        "SHA-256 of \$D2^0\$D3:",
        "Device: ^0, SCSI ID ^1",
        "Time: ^0 ms",
        "Time: less than 17 ms",
        "No Offload Manager is installed.",
        "No offload device is available.",
        "The device couldn\$D5t open a context. The error was ^0.",
        "The device couldn\$D5t hash it. The error was ^0.",
        "The file couldn\$D5t be read. The error was ^0.",
        "SHA-256 Demo"
    }
};

resource 'MBAR' (128) { { 128, 129, 130 } };

resource 'MENU' (128) {
    128, textMenuProc, 0x7FFFFFFD, enabled, "\0x14",
    {
        "About SHA-256 Demo\$C9", noIcon, noKey, noMark, plain;
        "-", noIcon, noKey, noMark, plain
    }
};

resource 'MENU' (129) {
    129, textMenuProc, allEnabled, enabled, "File",
    {
        "Hash File\$C9", noIcon, "O", noMark, plain;
        "Quit", noIcon, "Q", noMark, plain
    }
};

resource 'MENU' (130) {
    130, textMenuProc, 0x7FFFFFFD, enabled, "Edit",
    {
        "Undo", noIcon, "Z", noMark, plain;
        "-", noIcon, noKey, noMark, plain;
        "Cut", noIcon, "X", noMark, plain;
        "Copy", noIcon, "C", noMark, plain;
        "Paste", noIcon, "V", noMark, plain;
        "Clear", noIcon, noKey, noMark, plain
    }
};

/* Centered on a 512 by 342 screen, since System 6 doesn't center alerts */
resource 'ALRT' (128, "About") {
    {80, 96, 180, 416}, 128,
    { OK, visible, silent; OK, visible, silent; OK, visible, silent; OK, visible, silent },
    centerMainScreen
};

resource 'DITL' (128) {
    {
        {68, 240, 88, 306}, Button { enabled, "OK" },
        {12, 72, 60, 306}, StaticText { disabled,
            "SHA-256 Demo hashes text and files on an Offload device." }
    }
};

resource 'SIZE' (-1) {
    reserved, acceptSuspendResumeEvents, reserved, canBackground, doesActivateOnFGSwitch,
    backgroundAndForeground, dontGetFrontClicks, ignoreChildDiedEvents, is32BitCompatible,
    notHighLevelEventAware, onlyLocalHLEvents, notStationeryAware, dontUseTextEditServices,
    reserved, reserved, reserved,
    96 * 1024,
    64 * 1024
};
