/*
 * Offload Monitor, DRVR 26. Font/DA Mover gives it another number if 26 is taken, and its
 * owned resources follow it. Every string it shows is here.
 */
#include "MacTypes.r"

#define OWNED (-15552) /* 0xC000 + 26 * 32 */

data 'DRVR' (26, "\0x00Offload Monitor", purgeable) {
    $$read("monitor.drvr")
};

resource 'STR#' (OWNED, "Strings") {
    {
        "Offload Monitor",
        "\t^0\t^1\t^2\t^3",
        "Devices",
        "SCSI ID ^0",
        "LocalTalk",
        "Ethernet",
        "^0K in use, ^1K free",
        "Busy ^0%",
        "Off",
        "Not reachable",
        "Missing",
        "No offload devices were found.",
        "The Offload Manager isn\$D5t running.",
        "Programs",
        "Modules: ^0, ^1K",
        "Memory: ^0 bytes",
        "No programs have a context open.",
        "Work",
        "Stream ^0",
        "Running",
        "Running, ^0 queued",
        "Idle",
        "No streams are open.",
        "Recent faults",
        "^0 s ago",
        "Error ^0",
        "No faults.",
        "Transfers",
        "Sent ^0K",
        "Received ^0K",
        "^0 commands a second",
        "\tThe Offload Manager uses ^0K of the system heap.",
        "^0 queued",
        "Built-in state: ^0 bytes",
        "Device time",
        "Busy ^0 ms",
        "Bus ^0 ms"
    }
};
