/*
 * The control panel, 'cdev' -4064 in the Offload Manager file. It lists the devices the manager
 * knows. The SCSI devices come from the scan at startup or from Rescan, and the network devices
 * are the ones someone added with Add. It shows the selected device's details and built-ins,
 * and it changes the settings. It talks to the manager only through the library.
 *
 * Settings live in 'OMst' -4064 in this file. The panel writes the resource and hands the new
 * settings to the manager, which applies them at once.
 */

#include <Dialogs.h>
#include <Events.h>
#include <Fonts.h>
#include <Memory.h>
#include <Quickdraw.h>
#include <Resources.h>
#include <TextEdit.h>
#include <Retro68Runtime.h>
#include "OffloadManager.h"
#include "Text.h"

#define OWN_ID (-4064)
#define STRINGS OWN_ID
#define ADD_DIALOG OWN_ID
#define BUILTINS_DIALOG (-4061)
#define WARNING_ALERT (-4063)

/* The panel's items, counted from the first of its own */
enum {
    itemList = 1,
    itemRescan,
    itemAdd,
    itemRemove,
    itemDetails,
    itemUse,
    itemDefault,
    itemTitle,
    itemBuiltins
};

/* The Add dialog's items */
enum {
    addOK = 1,
    addCancel,
    addLocalTalk,
    addEthernet,
    addNameLabel,
    addName,
    addZoneLabel,
    addZone,
    addTitle,
    addOutline
};

/* The strings in 'STR#' -4064 */
enum {
    strScsiID = 1,
    strLocalTalk,
    strEthernet,
    strDefault,
    strOff,
    strNotReachable,
    strMissing,
    strRuntime,
    strMemory,
    strBuiltins,
    strBuiltin,
    strZone,
    strNoManager,
    strNoDevices,
    strNoAnswer,
    strNoNetwork,
    strIsDefault
};

/* The cdev messages */
enum {
    initDev = 0,
    hitDev,
    closeDev,
    nulDev,
    updateDev,
    activDev,
    deactivDev,
    keyEvtDev,
    macDev
};
#define cdevGenErr (-1)

#define ROW 12

typedef struct {
    Boolean manager;
    short count;
    short selected;
    short scsiCount;
    OMDeviceInfo info[OM_MAX_DEVICES];
    OMSettings settings;
} Panel;

static void itemRect(DialogPtr dp, short base, short item, Rect *r)
{
    short type;
    Handle h;
    GetDialogItem(dp, base + item, &type, &h, r);
}

static ControlHandle itemControl(DialogPtr dp, short base, short item)
{
    short type;
    Handle h;
    Rect r;
    GetDialogItem(dp, base + item, &type, &h, &r);
    return (ControlHandle)h;
}

static void load(Panel *p)
{
    long version;
    short i;
    p->manager = OMGetManagerVersion(&version) == noErr;
    p->count = 0;
    p->scsiCount = 0;
    if (!p->manager)
        return;
    OMCountDevices(&p->count);
    if (p->count > OM_MAX_DEVICES)
        p->count = OM_MAX_DEVICES;
    for (i = 0; i < p->count; i++) {
        OMGetDeviceInfo(i + 1, &p->info[i]);
        if (p->info[i].kind == omKindSCSI)
            p->scsiCount++;
    }
    OMGetSettings(&p->settings);
    if (p->selected >= p->count)
        p->selected = p->count - 1;
    if (p->selected < 0 && p->count > 0)
        p->selected = 0;
}

/* The name a row shows: the device's own name, or for a network device its address */
static void deviceName(const OMDeviceInfo *d, StringPtr s)
{
    if (d->kind == omKindSCSI && d->name[0])
        CopyStr(s, d->name);
    else if (d->kind == omKindSCSI)
        GetStr(STRINGS, strMissing, s);
    else
        CopyStr(s, d->address);
}

static void deviceKind(const OMDeviceInfo *d, StringPtr s)
{
    Str15 n;
    if (d->kind == omKindSCSI) {
        GetStr(STRINGS, strScsiID, s);
        NumStr(d->scsiID, n);
        Fill(s, n, NULL, NULL, NULL);
    } else {
        GetStr(STRINGS, d->kind == omKindLocalTalk ? strLocalTalk : strEthernet, s);
    }
}

/* The default device: the one chosen with Make Default, or else the one programs get */
static short defaultIndex(Panel *p)
{
    short i, d = 0;
    for (i = 0; i < p->count; i++)
        if (p->info[i].flags & omDevicePreferred)
            return i;
    if (OMGetPreferredDevice(&d) != noErr)
        return -1;
    return d - 1;
}

static void deviceState(Panel *p, short i, StringPtr s)
{
    const OMDeviceInfo *d = &p->info[i];
    s[0] = 0;
    if (!(d->flags & omDevicePresent))
        GetStr(STRINGS, d->kind == omKindSCSI ? strMissing : strNotReachable, s);
    else if (!(d->flags & omDeviceOn))
        GetStr(STRINGS, strOff, s);
    else if (i == defaultIndex(p))
        GetStr(STRINGS, strDefault, s);
}

static void drawText(ConstStringPtr s, short h, short v, short right)
{
    Rect clip;
    RgnHandle old = NewRgn();
    GetClip(old);
    SetRect(&clip, h, v - 10, right, v + 3);
    ClipRect(&clip);
    MoveTo(h, v);
    DrawString(s);
    SetClip(old);
    DisposeRgn(old);
}

static void drawList(DialogPtr dp, short base, Panel *p)
{
    Rect r, row;
    Str255 s;
    short i;
    itemRect(dp, base, itemList, &r);
    EraseRect(&r);
    FrameRect(&r);
    TextFont(3);
    TextSize(9);
    for (i = 0; i < p->count; i++) {
        const OMDeviceInfo *d = &p->info[i];
        short v = r.top + 1 + i * ROW;
        if (v + ROW > r.bottom - 1)
            break;
        deviceName(d, s);
        drawText(s, r.left + 4, v + 9, r.left + 112);
        deviceKind(d, s);
        drawText(s, r.left + 116, v + 9, r.left + 164);
        deviceState(p, i, s);
        drawText(s, r.left + 168, v + 9, r.right - 2);
        if (i == p->selected) {
            SetRect(&row, r.left + 1, v, r.right - 1, v + ROW);
            InvertRect(&row);
        }
    }
    if (p->count == 0) {
        GetStr(STRINGS, p->manager ? strNoDevices : strNoManager, s);
        SetRect(&row, r.left + 4, r.top + 2, r.right - 4, r.bottom - 2);
        TETextBox((Ptr)s + 1, s[0], &row, teFlushDefault);
    }
    TextFont(0);
    TextSize(12);
}

static void addLine(Handle text, ConstStringPtr s)
{
    if (GetHandleSize(text) > 0)
        PtrAndHand("\r", text, 1);
    PtrAndHand(s + 1, text, s[0]);
}

static void drawDetails(DialogPtr dp, short base, Panel *p)
{
    Rect r;
    Str255 s, a, b;
    Handle text;
    short i;
    itemRect(dp, base, itemDetails, &r);
    EraseRect(&r);
    if (p->selected < 0 || p->selected >= p->count)
        return;
    text = NewHandle(0);
    if (!text)
        return;
    {
        const OMDeviceInfo *d = &p->info[p->selected];
        deviceName(d, s);
        addLine(text, s);
        deviceKind(d, s);
        addLine(text, s);
        if (d->kind != omKindSCSI) {
            if (d->kind == omKindLocalTalk && d->zone[0]) {
                GetStr(STRINGS, strZone, s);
                Fill(s, d->zone, NULL, NULL, NULL);
                addLine(text, s);
            }
            GetStr(STRINGS, strNoNetwork, s);
            addLine(text, s);
        } else if (!(d->flags & omDevicePresent)) {
            GetStr(STRINGS, strNoAnswer, s);
            addLine(text, s);
        } else {
            GetStr(STRINGS, strRuntime, s);
            VersionStr(d->runtimeVersion, a);
            b[0] = 0;
            for (i = 0; i < d->archCount; i++) {
                Str15 code;
                if (i)
                    Append(b, "\p, ");
                CodeStr(d->arch[i], code);
                Append(b, code);
            }
            Fill(s, a, b, NULL, NULL);
            addLine(text, s);
            GetStr(STRINGS, strMemory, s);
            KStr(d->memoryTotal - d->memoryFree, a);
            KStr(d->memoryFree, b);
            Fill(s, a, b, NULL, NULL);
            addLine(text, s);
            GetStr(STRINGS, strBuiltins, s);
            NumStr(d->builtinCount, a);
            Fill(s, a, NULL, NULL, NULL);
            addLine(text, s);
        }
        if (p->selected == defaultIndex(p)) {
            GetStr(STRINGS, strIsDefault, s);
            addLine(text, s);
        }
    }
    TextFont(3);
    TextSize(9);
    HLock(text);
    TETextBox(*text, GetHandleSize(text), &r, teFlushDefault);
    DisposeHandle(text);
    TextFont(0);
    TextSize(12);
}

/* Changes a control only when its state differs, since each change redraws it */
static void setControl(DialogPtr dp, short base, short item, short hilite, short value)
{
    ControlHandle c = itemControl(dp, base, item);
    if (value >= 0 && GetControlValue(c) != value)
        SetControlValue(c, value);
    if ((*c)->contrlHilite != hilite)
        HiliteControl(c, hilite);
}

static void updateControls(DialogPtr dp, short base, Panel *p)
{
    Boolean have = p->selected >= 0 && p->selected < p->count;
    const OMDeviceInfo *d = have ? &p->info[p->selected] : NULL;
    setControl(dp, base, itemRescan, p->manager ? 0 : 255, -1);
    setControl(dp, base, itemAdd, p->manager ? 0 : 255, -1);
    setControl(dp, base, itemRemove, d && (d->flags & omDeviceAdded) ? 0 : 255, -1);
    setControl(dp, base, itemUse, d ? 0 : 255, d && (d->flags & omDeviceOn) ? 1 : 0);
    setControl(dp, base, itemBuiltins, d && (d->flags & omDevicePresent) && d->builtinCount ? 0 : 255,
               -1);
    setControl(dp, base, itemDefault, d && p->selected != defaultIndex(p) ? 0 : 255, -1);
}

static void drawAll(DialogPtr dp, short base, Panel *p)
{
    drawList(dp, base, p);
    drawDetails(dp, base, p);
    updateControls(dp, base, p);
}

/* Writes the settings into this file and hands them to the manager */
static void save(Panel *p)
{
    Handle h = Get1Resource('OMst', OWN_ID);
    if (h) {
        SetHandleSize(h, sizeof p->settings);
        if (MemError() == noErr) {
            BlockMove(&p->settings, *h, sizeof p->settings);
            ChangedResource(h);
            WriteResource(h);
        }
    }
    OMSetSettings(&p->settings);
    load(p);
}

static void toggleUse(Panel *p)
{
    const OMDeviceInfo *d = &p->info[p->selected];
    if (d->kind == omKindSCSI)
        p->settings.scsiOff ^= 1 << d->scsiID;
    else
        p->settings.net[p->selected - p->scsiCount].on ^= 1;
    save(p);
}

static void makeDefault(Panel *p)
{
    const OMDeviceInfo *d = &p->info[p->selected];
    p->settings.preferredKind = d->kind;
    p->settings.preferred = d->kind == omKindSCSI ? d->scsiID : p->selected - p->scsiCount;
    save(p);
}

static void removeDevice(Panel *p)
{
    short n = p->selected - p->scsiCount, i;
    OMSettings *s = &p->settings;
    if (n < 0 || n >= s->netCount)
        return;
    for (i = n; i < s->netCount - 1; i++)
        s->net[i] = s->net[i + 1];
    s->netCount--;
    if (s->preferredKind != 0 && s->preferredKind != omKindSCSI) {
        if (s->preferred == n)
            s->preferredKind = s->preferred = 0;
        else if (s->preferred > n)
            s->preferred--;
    }
    save(p);
}

/* Draws the bold outline around the Add dialog's default button */
static pascal void drawOutline(DialogPtr dp, short item)
{
    Rect r;
    short type;
    Handle h;
    GetDialogItem(dp, item, &type, &h, &r);
    PenSize(3, 3);
    InsetRect(&r, -4, -4);
    FrameRoundRect(&r, 16, 16);
    PenNormal();
}

static void setRadio(DialogPtr dp, short on)
{
    short type;
    Handle h;
    Rect r;
    GetDialogItem(dp, addLocalTalk, &type, &h, &r);
    SetControlValue((ControlHandle)h, on == addLocalTalk);
    GetDialogItem(dp, addEthernet, &type, &h, &r);
    SetControlValue((ControlHandle)h, on == addEthernet);
}

static void itemText(DialogPtr dp, short item, StringPtr s)
{
    short type;
    Handle h;
    Rect r;
    GetDialogItem(dp, item, &type, &h, &r);
    GetDialogItemText(h, s);
    if (s[0] > 32)
        s[0] = 32;
}

/* Asks for a network device, warns what adding it means and adds it */
static void addDevice(Panel *p)
{
    DialogPtr dp;
    short item = 0, kind = addLocalTalk, type;
    Handle h;
    Rect r;
    OMNetDevice n;
    GrafPtr port;

    if (p->settings.netCount >= OM_MAX_NET) {
        SysBeep(10);
        return;
    }
    GetPort(&port);
    dp = GetNewDialog(ADD_DIALOG, NULL, (WindowPtr)-1);
    if (!dp)
        return;
    GetDialogItem(dp, addOutline, &type, &h, &r);
    SetDialogItem(dp, addOutline, type, (Handle)drawOutline, &r);
    setRadio(dp, kind);
    {
        /* System 6 doesn't place a dialog for itself, so it goes a third of the way down the
         * main screen. */
        GrafPtr wm;
        Rect screen, box = dp->portRect;
        GetWMgrPort(&wm);
        screen = wm->portRect;
        MoveWindow(dp, (screen.right - box.right) / 2,
                   20 + (screen.bottom - 20 - box.bottom) / 3, false);
    }
    ShowWindow(dp);
    do {
        ModalDialog(NULL, &item);
        if (item == addLocalTalk || item == addEthernet) {
            kind = item;
            setRadio(dp, kind);
        }
        if (item == addOK) {
            itemText(dp, addName, n.address);
            if (n.address[0] == 0) {
                SysBeep(10);
                item = 0;
            }
        }
    } while (item != addOK && item != addCancel);
    if (item == addOK) {
        if (kind == addLocalTalk)
            itemText(dp, addZone, n.zone);
        else
            n.zone[0] = 0;
    }
    DisposeDialog(dp);
    SetPort(port);
    if (item != addOK)
        return;
    /* The warning's first button, Cancel, is its default. */
    if (CautionAlert(WARNING_ALERT, NULL) != 2)
        return;
    n.kind = kind == addLocalTalk ? omKindLocalTalk : omKindEthernet;
    n.on = true;
    n.pad = 0;
    p->settings.net[p->settings.netCount++] = n;
    p->selected = p->count;
    save(p);
}

/* The Built-ins dialog. Its items */
enum { biDone = 1, biUp, biDown, biText };

static TEHandle biTE;

static pascal void drawBuiltinText(DialogPtr dp, short item)
{
    Rect r;
    short type;
    Handle h;
    GetDialogItem(dp, item, &type, &h, &r);
    InsetRect(&r, -2, -2);
    FrameRect(&r);
    TEUpdate(&r, biTE);
}

/* Shows each built-in's schema and version of the selected device, which scroll in a box */
static void showBuiltins(short device)
{
    DialogPtr dp;
    GrafPtr port;
    OMDeviceInfo info;
    Handle text, h;
    Rect r, dest;
    short item = 0, type, i;
    long page, total;

    if (OMGetDeviceInfo(device, &info) != noErr)
        return;
    text = NewHandle(0);
    if (!text)
        return;
    for (i = 1; i <= info.builtinCount; i++) {
        Str255 schema, line, num;
        unsigned long version;
        Str255 name;
        if (OMListBuiltin(device, i, name, &version, schema) != noErr)
            break;
        GetStr(STRINGS, strBuiltin, line);
        NumStr(version, num);
        Fill(line, schema, num, NULL, NULL);
        addLine(text, line);
    }
    GetPort(&port);
    dp = GetNewDialog(BUILTINS_DIALOG, NULL, (WindowPtr)-1);
    if (!dp) {
        DisposeHandle(text);
        return;
    }
    GetDialogItem(dp, biText, &type, &h, &r);
    SetDialogItem(dp, biText, type, (Handle)drawBuiltinText, &r);
    SetPort(dp);
    TextFont(1);
    TextSize(9);
    dest = r;
    biTE = TENew(&dest, &r);
    HLock(text);
    TESetText(*text, GetHandleSize(text), biTE);
    DisposeHandle(text);
    page = r.bottom - r.top;
    total = (long)(*biTE)->nLines * (*biTE)->lineHeight;
    {
        GrafPtr wm;
        Rect screen, box = dp->portRect;
        GetWMgrPort(&wm);
        screen = wm->portRect;
        MoveWindow(dp, (screen.right - box.right) / 2,
                   20 + (screen.bottom - 20 - box.bottom) / 3, false);
    }
    ShowWindow(dp);
    {
        long top = 0, step = page - 22, max = total > page ? total - page : 0, to;
        do {
            ModalDialog(NULL, &item);
            to = top;
            if (item == biUp)
                to = top - step;
            else if (item == biDown)
                to = top + step;
            if (to < 0)
                to = 0;
            if (to > max)
                to = max;
            if (to != top) {
                TEScroll(0, (short)(top - to), biTE);
                top = to;
            }
        } while (item != biDone);
    }
    TEDispose(biTE);
    DisposeDialog(dp);
    SetPort(port);
}

static void click(DialogPtr dp, short base, Panel *p, EventRecord *ev)
{
    Rect r;
    Point pt = ev->where;
    short row;
    itemRect(dp, base, itemList, &r);
    GlobalToLocal(&pt);
    row = (pt.v - r.top - 1) / ROW;
    if (row >= 0 && row < p->count && row != p->selected) {
        p->selected = row;
        drawAll(dp, base, p);
    }
}

pascal long PanelMain(short message, short item, short numItems, short panelID,
                      EventRecord *ev, long value, DialogPtr dp)
{
    Panel *p;
    Handle h = (Handle)value;
    RETRO68_RELOCATE();
    (void)panelID;

    if (message == macDev)
        return 1;
    if (message == initDev) {
        h = NewHandleClear(sizeof(Panel));
        if (!h)
            return cdevGenErr;
        HLock(h);
        p = (Panel *)*h;
        p->selected = -1;
        load(p);
        drawAll(dp, numItems, p);
        HUnlock(h);
        return (long)h;
    }
    if (!h || value == cdevGenErr)
        return value;
    HLock(h);
    p = (Panel *)*h;
    switch (message) {
    case hitDev:
        switch (item - numItems) {
        case itemList:
            click(dp, numItems, p, ev);
            break;
        case itemRescan: {
            CursHandle watch = GetCursor(watchCursor);
            if (watch)
                SetCursor(*watch);
            OMRescan();
            load(p);
            InitCursor();
            drawAll(dp, numItems, p);
            break;
        }
        case itemAdd:
            addDevice(p);
            drawAll(dp, numItems, p);
            break;
        case itemRemove:
            removeDevice(p);
            drawAll(dp, numItems, p);
            break;
        case itemUse:
            toggleUse(p);
            drawAll(dp, numItems, p);
            break;
        case itemBuiltins:
            showBuiltins(p->selected + 1);
            break;
        case itemDefault:
            makeDefault(p);
            drawAll(dp, numItems, p);
            break;
        }
        break;
    case updateDev:
    case activDev:
        drawAll(dp, numItems, p);
        break;
    case closeDev:
        HUnlock(h);
        DisposeHandle(h);
        return 0;
    }
    HUnlock(h);
    return value;
}
