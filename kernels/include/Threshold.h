/*
 * The parameter block of the threshold kernel. The kernel and a Mac program share this header.
 * The kernel includes OffloadKernel.h before it, and a Mac program includes OffloadManager.h.
 * Both define OM_U32 and OM_U16.
 */
#ifndef THRESHOLD_H
#define THRESHOLD_H

typedef struct {
    OM_U32 pixels, bits;       /* device memory, in and out */
    OM_U32 width, height;      /* width is a multiple of 8 */
    OM_U16 level;              /* a darker pixel than this is black */
    OM_U16 unused;
} ThresholdArgs;

#endif
