/* Pascal string helpers shared by the control panel, Offload Monitor and the demo */
#ifndef TEXT_H
#define TEXT_H

#include <MacTypes.h>

/* Gets string index of 'STR#' id, or an empty string */
void GetStr(short id, short index, StringPtr out);
/* Replaces ^0 to ^3 in s with the strings in args */
void Fill(StringPtr s, ConstStringPtr a0, ConstStringPtr a1, ConstStringPtr a2,
          ConstStringPtr a3);
void Append(StringPtr s, ConstStringPtr t);
void AppendChar(StringPtr s, char c);
void NumStr(long n, StringPtr out);
/* A size in K, rounded up */
void KStr(unsigned long bytes, StringPtr out);
/* A four-character code, such as an architecture */
void CodeStr(unsigned long code, StringPtr out);
/* A runtime version, such as 0.1 */
void VersionStr(unsigned long v, StringPtr out);
void CopyStr(StringPtr to, ConstStringPtr from);

#endif
