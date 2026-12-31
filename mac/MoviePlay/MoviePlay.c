/*
 * MoviePlay plays one QuickTime movie in a window. It asks for the movie, and the space bar
 * plays it from the start. While the movie plays, the program only calls MoviesTask, so the
 * decoder gets all the time the Mac has. The S key also plays the movie, but it gives other
 * programs time four times a second, so the Offload Monitor can update. A click stops the
 * movie. Any other key quits.
 *
 * It calls nothing but QuickTime, which picks the decoder. It works the same with and without
 * the H.263 Offload extension.
 */

#include <Dialogs.h>
#include <Events.h>
#include <Fonts.h>
#include <Gestalt.h>
#include <Movies.h>
#include <Quickdraw.h>
#include <StandardFile.h>
#include <Windows.h>

static Movie openMovie(WindowPtr *w)
{
    SFTypeList types = {MovieFileType};
    StandardFileReply reply;
    Movie movie = NULL;
    short file;
    Rect box;

    StandardGetFile(NULL, 1, types, &reply);
    if (!reply.sfGood || OpenMovieFile(&reply.sfFile, &file, fsRdPerm) != noErr)
        return NULL;
    /* The movie plays from the disk. */
    if (NewMovieFromFile(&movie, file, NULL, NULL, newMovieActive, NULL) != noErr)
        return NULL;
    GetMovieBox(movie, &box);
    OffsetRect(&box, -box.left, -box.top);
    SetMovieBox(movie, &box);
    OffsetRect(&box, 20, 50);
    *w = NewCWindow(NULL, &box, reply.sfFile.name, true, noGrowDocProc, (WindowPtr)-1, false, 0);
    SetPort(*w);
    SetMovieGWorld(movie, (CGrafPtr)*w, NULL);
    GoToBeginningOfMovie(movie);
    MoviesTask(movie, 0);
    return movie;
}

static void play(Movie movie, Boolean share)
{
    EventRecord event;
    unsigned long last = TickCount();

    GoToBeginningOfMovie(movie);
    PrerollMovie(movie, 0, GetMoviePreferredRate(movie));
    StartMovie(movie);
    while (!IsMovieDone(movie) && !Button()) {
        MoviesTask(movie, 0);
        if (share && TickCount() - last >= 15) {
            WaitNextEvent(0, &event, 0, NULL);
            last = TickCount();
        }
    }
    StopMovie(movie);
}

int main(void)
{
    EventRecord event;
    WindowPtr w;
    Movie movie;
    long version;

    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    TEInit();
    InitDialogs(NULL);
    InitCursor();
    if (Gestalt(gestaltQuickTime, &version) != noErr || EnterMovies() != noErr) {
        SysBeep(10);
        return 1;
    }
    movie = openMovie(&w);
    while (movie) {
        if (!WaitNextEvent(everyEvent, &event, 10, NULL))
            continue;
        if (event.what == updateEvt) {
            BeginUpdate(w);
            UpdateMovie(movie);
            MoviesTask(movie, 0);
            EndUpdate(w);
        } else if (event.what == keyDown) {
            char key = event.message & charCodeMask;

            if (key != ' ' && key != 's')
                break;
            play(movie, key == 's');
        }
    }
    if (movie) {
        DisposeMovie(movie);
        DisposeWindow(w);
    }
    ExitMovies();
    return 0;
}
