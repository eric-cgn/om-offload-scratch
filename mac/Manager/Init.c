/*
 * The INIT. System 6 and System 7 run it at startup from the Offload Manager file, because
 * they load INIT resources from files of type 'cdev'. It must be loaded into the system heap,
 * so the resource has its sysHeap attribute. It detaches itself and stays there.
 *
 * It reads the settings, copies the call kernels into the system heap, shows its icon, finds
 * the Offload devices on the SCSI bus, patches ExitToShell and Launch and registers the
 * Gestalt selector 'omgr'.
 */

#include <Gestalt.h>
#include <Memory.h>
#include <Resources.h>
#include <Retro68Runtime.h>
#include <Traps.h>
#include "Manager.h"

#define OWN_ID (-4064)

/* The original traps, which the patches jump to. They are named here so the patches can
 * reach them from assembly. */
ProcPtr gOldExitToShell;
ProcPtr gOldLaunch;

void InitMain(void);

/* The entry. It keeps every register for the system, and it reaches InitMain PC-relative,
 * because nothing is relocated yet. The patches save the registers the C code may change,
 * call the manager and go on to the original trap. */
asm(".section .text.entry,\"ax\"\n"
    ".globl InitEntry\n"
    "InitEntry:\n"
    "    movem.l %d0-%d7/%a0-%a6,-(%sp)\n"
    "    jsr InitMain(%pc)\n"
    "    movem.l (%sp)+,%d0-%d7/%a0-%a6\n"
    "    rts\n"
    ".globl ExitPatch\n"
    "ExitPatch:\n"
    "    movem.l %d0-%d2/%a0-%a1,-(%sp)\n"
    "    jsr ProgramGone\n"
    "    movem.l (%sp)+,%d0-%d2/%a0-%a1\n"
    "    move.l gOldExitToShell,-(%sp)\n"
    "    rts\n"
    ".globl LaunchPatch\n"
    "LaunchPatch:\n"
    "    movem.l %d0-%d2/%a0-%a1,-(%sp)\n"
    "    jsr LaunchHappening\n"
    "    movem.l (%sp)+,%d0-%d2/%a0-%a1\n"
    "    move.l gOldLaunch,-(%sp)\n"
    "    rts\n"
    ".text\n");

/* NewGestalt is trap A3AD. Multiversal declares it with A1AD, which is Gestalt itself. */
static OSErr newGestalt(OSType selector, ProcPtr proc)
{
    register OSErr result __asm__("%d0");
    register OSType sel __asm__("%d0") = selector;
    register ProcPtr p __asm__("%a0") = proc;
    __asm__ volatile(".short 0xA3AD" : "=r"(result) : "r"(sel), "r"(p) : "%d1", "%d2", "%a1", "cc", "memory");
    return result;
}

void ExitPatch(void);
void LaunchPatch(void);

static pascal OSErr gestaltProc(OSType selector, long *response)
{
    (void)selector;
    *response = (long)&omTable;
    return noErr;
}

static void readSettings(void)
{
    Handle h = Get1Resource('OMst', OWN_ID);
    long n;
    g.settings.version = 1;
    if (!h)
        return;
    n = GetHandleSize(h);
    if (n > (long)sizeof g.settings)
        n = sizeof g.settings;
    Copy(&g.settings, *h, n);
    if (g.settings.version != 1 || g.settings.netCount > OM_MAX_NET) {
        short i;
        for (i = 0; i < (short)sizeof g.settings; i++)
            ((char *)&g.settings)[i] = 0;
        g.settings.version = 1;
    }
    ReleaseResource(h);
}

/* Each 'OMMD' resource is a build of the call kernel. Its name is its architecture. */
static void readCallKernels(void)
{
    short i, n = Count1Resources('OMMD');
    for (i = 1; i <= n && g.callKernelCount < MAX_CALL_KERNELS; i++) {
        Handle h = Get1IndResource('OMMD', i);
        CallKernel *k = &g.callKernels[g.callKernelCount];
        short id;
        ResType type;
        Str255 name;
        if (!h)
            continue;
        GetResInfo(h, &id, &type, name);
        if (name[0] == 4) {
            k->length = GetHandleSize(h);
            k->image = NewPtrSys(k->length);
            if (k->image) {
                BlockMove(*h, k->image, k->length);
                k->arch = Get32(name + 1);
                g.systemHeapBytes += k->length;
                g.callKernelCount++;
            }
        }
        ReleaseResource(h);
    }
}

void InitMain(void)
{
    Handle self, icon;
    RETRO68_RELOCATE();

    self = Get1Resource('INIT', OWN_ID);
    icon = Get1Resource('ICN#', OWN_ID);
    if (!self || HandleZone(self) != *(THz *)0x2A6)
        return;
    if (icon)
        ShowIcon(icon);
    HLock(self);
    DetachResource(self);
    g.systemHeapBytes = GetHandleSize(self) + GetPtrSize(relocState.bssPtr);

    g.waitingDevice = -1;
    g.answerMode = -1;
    readSettings();
    readCallKernels();
    ScanScsi(false);

    gOldExitToShell = GetToolTrapAddress(_ExitToShell);
    SetToolTrapAddress((ProcPtr)ExitPatch, _ExitToShell);
    gOldLaunch = GetToolTrapAddress(_Launch);
    SetToolTrapAddress((ProcPtr)LaunchPatch, _Launch);
    newGestalt(gestaltOffloadManager, (ProcPtr)gestaltProc);
}
