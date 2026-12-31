/* A read-only text pane with a scroll bar. Pane.h describes it. */
#include "Pane.h"

static Pane *tracking;

static short lineHeight(Pane *p)
{
    return (**p->te).lineHeight;
}

static short visibleLines(Pane *p)
{
    return (p->box.bottom - p->box.top) / lineHeight(p);
}

static short firstLine(Pane *p)
{
    return ((**p->te).viewRect.top - (**p->te).destRect.top) / lineHeight(p);
}

static void syncBar(Pane *p)
{
    short lines = (**p->te).nLines, max = lines - visibleLines(p);
    if (max < 0)
        max = 0;
    SetControlMaximum(p->bar, max);
    SetControlValue(p->bar, firstLine(p));
}

static void scrollTo(Pane *p, short line)
{
    short now = firstLine(p);
    if (line != now)
        TEScroll(0, (now - line) * lineHeight(p), p->te);
}

void PaneNew(Pane *p, WindowPtr win, const Rect *box, short font, short size)
{
    Rect bar;
    GrafPtr save;
    GetPort(&save);
    SetPort(win);
    TextFont(font);
    TextSize(size);
    p->win = win;
    p->box = *box;
    p->te = TENew(box, box);
    TEAutoView(false, p->te);
    SetRect(&bar, box->right, box->top - 1, box->right + 16, box->bottom + 1);
    p->bar = NewControl(win, &bar, "\p", true, 0, 0, 0, scrollBarProc, 0);
    syncBar(p);
    SetPort(save);
}

void PaneSet(Pane *p, const char *text, long length, Boolean atEnd)
{
    GrafPtr save;
    short lines, vis;
    GetPort(&save);
    SetPort(p->win);
    if (length > 32000)
        length = 32000;
    TESetText((Ptr)text, length, p->te);
    (**p->te).destRect = p->box;
    TECalText(p->te);
    lines = (**p->te).nLines;
    vis = visibleLines(p);
    if (atEnd && lines > vis)
        TEScroll(0, -(lines - vis) * lineHeight(p), p->te);
    syncBar(p);
    EraseRect(&p->box);
    TEUpdate(&p->box, p->te);
    SetPort(save);
}

void PaneDraw(Pane *p)
{
    EraseRect(&p->box);
    TEUpdate(&p->box, p->te);
    DrawControls(p->win);
}

static pascal void action(ControlHandle c, short part)
{
    short v = GetControlValue(c), max = GetControlMaximum(c), page, to;
    page = visibleLines(tracking) - 1;
    switch (part) {
    case inUpButton: to = v - 1; break;
    case inDownButton: to = v + 1; break;
    case inPageUp: to = v - page; break;
    case inPageDown: to = v + page; break;
    default: return;
    }
    if (to < 0)
        to = 0;
    if (to > max)
        to = max;
    SetControlValue(c, to);
    scrollTo(tracking, to);
}

void PaneClick(Pane *p, Point where)
{
    ControlHandle c;
    short part = FindControl(where, p->win, &c);
    if (c != p->bar || !part)
        return;
    tracking = p;
    if (part == inThumb) {
        short before = GetControlValue(c);
        if (TrackControl(c, where, NULL))
            scrollTo(p, GetControlValue(c));
        (void)before;
    } else {
        TrackControl(c, where, (ControlActionUPP)action);
    }
}

void PaneActivate(Pane *p, Boolean on)
{
    HiliteControl(p->bar, on ? 0 : 255);
}
