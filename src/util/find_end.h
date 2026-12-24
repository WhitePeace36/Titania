#pragma once
/* A folder listing (FindFirstFile, FindNextFile) that ended: was that its end? For everything that copies, moves or deletes what a listing told */

/* e: GetLastError() after a FindFirstFile that failed or the last FindNextFile. False: that was all, or there is no such folder or name */
static inline bool tt_find_broke_off(unsigned e)
{
    switch (e) {
    case 2 /* ERROR_FILE_NOT_FOUND */: case 3 /* ERROR_PATH_NOT_FOUND */: case 18 /* ERROR_NO_MORE_FILES */:
    case 53 /* ERROR_BAD_NETPATH */: case 123 /* ERROR_INVALID_NAME */: case 267 /* ERROR_DIRECTORY */:
    case 206 /* ERROR_FILENAME_EXCED_RANGE */: case 1921 /* ERROR_CANT_RESOLVE_FILENAME, a link that leads to itself */: return false;
    default: return true;
    }
}
