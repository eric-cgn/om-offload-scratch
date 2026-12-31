/* A read-only text pane with a scroll bar, for the response and the log */
#ifndef PANE_H
#define PANE_H

#include <Multiverse.h>

typedef struct {
    TEHandle te;
    ControlHandle bar;
    WindowPtr win;
    Rect box;
} Pane;

/* box is the area of the text. The scroll bar goes to the right of it. */
void PaneNew(Pane *p, WindowPtr win, const Rect *box, short font, short size);
/* Replaces the text. atEnd scrolls to the end, and otherwise the text starts at the top. */
void PaneSet(Pane *p, const char *text, long length, Boolean atEnd);
void PaneDraw(Pane *p);
void PaneClick(Pane *p, Point where);
void PaneActivate(Pane *p, Boolean on);

#endif
