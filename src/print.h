/* Printing internals shared by winspool.cpp (printers, DEVMODE, forms, jobs, the PDF writer), gdi.cpp
 * (printer DCs) and comdlg_print.cpp (PrintDlg, PrintDlgEx, PageSetupDlg). */
#pragma once
#include "titania.h"
#include <string>
#include <vector>

typedef std::basic_string<WCHAR> tt_wstr;

/* DEVMODEW / DEVMODEA (the printer part of the unions) */
template <typename C> struct tt_devmode_t {
    C dmDeviceName[32];
    WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    DWORD dmFields;
    short dmOrientation, dmPaperSize, dmPaperLength, dmPaperWidth, dmScale, dmCopies, dmDefaultSource, dmPrintQuality;
    short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    C dmFormName[32];
    WORD dmLogPixels;
    DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmNup, dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
};
typedef tt_devmode_t<WCHAR> tt_devmodew;
typedef tt_devmode_t<char> tt_devmodea;
static_assert(sizeof(tt_devmodew) == 220 && sizeof(tt_devmodea) == 156, "DEVMODE layout");

/* a page as a DC sees it, from a DEVMODE: pixels at the printer's resolution */
struct tt_page_metrics {
    int dpi_x, dpi_y;
    int phys_w, phys_h;     /* the whole sheet */
    int off_x, off_y;       /* the printable area's corner on it */
    int res_w, res_h;       /* the printable area */
    bool color;
};

struct tt_printer_desc {
    tt_wstr name, port, driver, comment, location;
    DWORD status = 0, attributes = 0;
    bool pdf = false, is_default = false;
};

/* the printers there are now ("Microsoft Print to PDF" first, then CUPS queues) */
std::vector<tt_printer_desc> tt_printers(void);
bool tt_printer_find(const WCHAR *name, tt_printer_desc *out);   /* case-insensitive; false: ERROR_INVALID_PRINTER_NAME set */
tt_wstr tt_printer_default(void);
/* the printer's DEVMODE with the fields 'in' sets merged in ('in' a DEVMODEW, or a DEVMODEA when !wide; NULL:
 * defaults). false: no such printer (ERROR_INVALID_PRINTER_NAME set) */
bool tt_printer_devmode(const WCHAR *name, const void *in, bool wide, tt_devmodew *out);
void tt_devmode_metrics(const tt_devmodew *dm, tt_page_metrics *m);
void tt_devmode_w_to_a(const tt_devmodew *w, tt_devmodea *a);
void tt_devmode_a_to_w(const tt_devmodea *a, tt_devmodew *w);   /* only the fields within a->dmSize */

/* forms (paper sizes) */
struct tt_form { short id; const char16_t *name; int w, h; /* 1/1000 mm */ };
const tt_form *tt_forms(int *n);
const tt_form *tt_form_by_id(int id);

/* a print job: a PDF from GDI pages (or raw bytes), written to a file or handed to CUPS at the end.
 * output: DOCINFO's lpszOutput (a file, a port name, or NULL). NULL with the last error set
 * (ERROR_CANCELLED when the user cancelled the save dialog). */
struct tt_print_job;
tt_print_job *tt_print_job_start(const WCHAR *printer, const tt_devmodew *dm, const WCHAR *title, const WCHAR *output, bool raw);
int tt_print_job_id(const tt_print_job *j);
bool tt_print_job_write(tt_print_job *j, const void *data, size_t n);   /* raw jobs */
/* a page of 0x00RRGGBB pixels (pitch in pixels) */
bool tt_print_job_page(tt_print_job *j, const uint32_t *px, long pitch, int w, int h, int dpi_x, int dpi_y);
bool tt_print_job_end(tt_print_job *j);     /* finishes and frees it; false with the last error set */
void tt_print_job_abort(tt_print_job *j);   /* discards and frees it */

/* comdlg_print.cpp: the printer properties dialog (DocumentProperties with DM_IN_PROMPT): IDOK / IDCANCEL */
int tt_printer_properties_dialog(HWND owner, tt_devmodew *dm);
