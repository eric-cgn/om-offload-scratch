/* OmBench's resources. Every string it shows is here. */
#include "Processes.r"
#include "Menus.r"
#include "Dialogs.r"
#include "MacTypes.r"

resource 'STR#' (128, "Strings") {
    {
        "OmBench",
        "Device: ^0, SCSI ID ^1",
        "Checking SHA-256 on the 68000.",
        "Running ^0 on ^1 bytes.",
        "^0 ^1 bytes: ^2 \$B5s each, ^3 bytes a second",
        "68000",
        "Hashing",
        "Copy to",
        "Copy from",
        "Done. The results are in ^0.",
        "The results couldn\$D5t be saved. The error was ^0.",
        "No Offload Manager is installed.",
        "No offload device is available.",
        "The device couldn\$D5t open a context. The error was ^0.",
        "A call to the device failed. The error was ^0.",
        "A digest from the device was wrong.",
        "The 68000 hash failed its test."
    }
};

resource 'MBAR' (128) { { 128, 129 } };

resource 'MENU' (128) {
    128, textMenuProc, 0x7FFFFFFD, enabled, "\0x14",
    {
        "About OmBench\$C9", noIcon, noKey, noMark, plain;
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
            "OmBench times SHA-256 on the 68000 and on an Offload device, and plain copies to and from the device. Hold Option while it opens to skip the 68000." }
    }
};

resource 'SIZE' (-1) {
    reserved, acceptSuspendResumeEvents, reserved, canBackground, doesActivateOnFGSwitch,
    backgroundAndForeground, dontGetFrontClicks, ignoreChildDiedEvents, is32BitCompatible,
    notHighLevelEventAware, onlyLocalHLEvents, notStationeryAware, dontUseTextEditServices,
    reserved, reserved, reserved,
    320 * 1024,
    256 * 1024
};
