/*
 * The Offload Manager file, type 'cdev'. It holds the INIT that installs the manager at
 * startup and the control panel. Every string the control panel shows is here.
 */
#include "Dialogs.r"
#include "MacTypes.r"
#include "Finder.r"
#include "icons.r"
/* The call kernel, one 'OMMD' resource for each architecture it was built for (tools/cc.sh) */
#include "kernels.r"

#define OWN_ID (-4064)

/* The manager. INIT 31 loads it into the system heap, because of its sysHeap attribute. */
data 'INIT' (OWN_ID, "Offload Manager", sysHeap, locked) {
    $$read("manager.flt")
};

/* The system heap the manager needs, which INIT 31 makes room for before it loads the INIT.
 * The code and its tables take about 28K. A call kernel adds its own size. */
data 'sysz' (0) {
    $"0000 E000"
};

/* The control panel */
data 'cdev' (OWN_ID, "Offload Manager", purgeable) {
    $$read("panel.flt")
};

/* The settings, with no devices turned off and no network devices. The control panel
 * writes the rest when it saves them. */
data 'OMst' (OWN_ID, "Settings") {
    $"0001 0000 0000 0000"
};

/* The control panel's area: all of it */
data 'nrct' (OWN_ID) {
    $"0001 FFFF 0057 00FF 0142"
};

/* It runs on every Mac */
data 'mach' (OWN_ID) {
    $"FFFF 0000"
};

resource 'DITL' (OWN_ID) {
    {
        {24, 96, 86, 316}, UserItem { enabled },
        {92, 96, 110, 160}, Button { enabled, "Rescan" },
        {92, 166, 110, 236}, Button { enabled, "Add\$C9" },
        {92, 242, 110, 316}, Button { enabled, "Remove" },
        {118, 96, 194, 316}, UserItem { disabled },
        {222, 96, 238, 214}, CheckBox { enabled, "Use this device" },
        {220, 220, 240, 316}, Button { enabled, "Make Default" },
        {6, 96, 22, 316}, StaticText { disabled, "Offload Devices" },
        {196, 96, 214, 196}, Button { enabled, "Built-ins\$C9" }
    }
};

resource 'STR#' (OWN_ID, "Strings") {
    {
        "SCSI ID ^0",
        "LocalTalk",
        "Ethernet",
        "Default",
        "Off",
        "Not reachable",
        "Missing",
        "Runtime ^0. Kernels: ^1.",
        "Memory: ^0K in use, ^1K free.",
        "Built-ins: ^0",
        "^0 (version ^1)",
        "Zone: ^0",
        "The Offload Manager isn\$D5t running. Restart the Mac to start it.",
        "No offload devices were found.",
        "The device didn\$D5t answer. Click Rescan to look again.",
        "This Mac can\$D5t reach network offload devices yet.",
        "This is the default device."
    }
};

/* The built-ins of a device */
resource 'DLOG' (-4061, "Built-ins") {
    {0, 0, 280, 440}, dBoxProc, invisible, noGoAway, 0, -4061, "", centerMainScreen
};

resource 'DITL' (-4061) {
    {
        {250, 350, 270, 430}, Button { enabled, "Done" },
        {250, 10, 270, 80}, Button { enabled, "Up" },
        {250, 90, 270, 160}, Button { enabled, "Down" },
        {12, 12, 240, 428}, UserItem { disabled }
    }
};

/* Add, for a LocalTalk or Ethernet offload device */
resource 'DLOG' (OWN_ID, "Add") {
    {0, 0, 146, 320}, dBoxProc, invisible, noGoAway, 0, -4063, "", centerMainScreen
};

resource 'DITL' (-4063) {
    {
        {112, 230, 132, 300}, Button { enabled, "Add" },
        {112, 144, 132, 214}, Button { enabled, "Cancel" },
        {36, 20, 52, 120}, RadioButton { enabled, "LocalTalk" },
        {36, 130, 52, 230}, RadioButton { enabled, "Ethernet" },
        {62, 20, 78, 144}, StaticText { disabled, "Name or address:" },
        {62, 150, 78, 300}, EditText { enabled, "" },
        {86, 20, 102, 144}, StaticText { disabled, "Zone:" },
        {86, 150, 102, 300}, EditText { enabled, "" },
        {10, 20, 26, 300}, StaticText { disabled, "Add a network offload device." },
        {108, 226, 136, 304}, UserItem { disabled }
    }
};

/* The warning before a network device is added. Cancel is the default. System 6 puts an
 * alert where its rectangle says, so the rectangle is centered on a 512 by 342 screen. */
resource 'ALRT' (-4063, "Network Warning") {
    {80, 91, 200, 421}, -4062,
    { OK, visible, silent; OK, visible, silent; OK, visible, silent; OK, visible, silent },
    centerMainScreen
};

resource 'DITL' (-4062) {
    {
        {88, 250, 108, 316}, Button { enabled, "Cancel" },
        {88, 170, 108, 236}, Button { enabled, "Add" },
        {10, 72, 76, 316}, StaticText { disabled,
            "Every computer on that network can see the data this Mac sends to the device. Add it anyway?" }
    }
};

data 'ICN#' (OWN_ID) {
    CHIP_ICON
};

resource 'FREF' (OWN_ID) { 'cdev', 0, "" };

resource 'BNDL' (OWN_ID) {
    'OMgr', 0,
    {
        'ICN#', { 0, OWN_ID },
        'FREF', { 0, OWN_ID }
    }
};

data 'OMgr' (0, "Owner") {
    $"00"
};

resource 'vers' (1) {
    0x00, 0x10, development, 0x01, verUS,
    "0.1d1",
    "0.1d1, OneInAMillion Software"
};
