/*
 * The types that programs and the structs in OMBuiltins.h share. OffloadManager.h includes
 * this file. A kernel and a program can share one header for a struct that holds the arguments
 * of a launch, because OM_U32 and OM_U16 mean the same size of number on the device and on the
 * Mac. The kernel header OffloadKernel.h defines them for the device.
 */
#ifndef OM_TYPES_H
#define OM_TYPES_H

/* A handle to device memory */
typedef unsigned long OMMem;

#define OM_U32 unsigned long
#define OM_U16 unsigned short

#endif
