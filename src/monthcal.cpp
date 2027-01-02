/*
 * comctl32: the month calendar control (SysMonthCal32), classic look.
 *
 *  - Calendar math (leap years, day-of-week, days-in-month, date validation & clamping) and multi-month
 *    grid layout (columns x rows fitted to client area, minimum required rect, MCM_SIZERECTTOMIN,
 *    MCM_GETCALENDARCOUNT, MCM_GETMONTHRANGE GMR_VISIBLE / GMR_DAYSTATE).
 *  - Selection: single-date (MCM_GETCURSEL / SETCURSEL) and multi-select (MCS_MULTISELECT with
 *    MCM_GETSELRANGE / SETSELRANGE / GETMAXSELCOUNT / SETMAXSELCOUNT), range limits (MCM_GETRANGE /
 *    SETRANGE), today (MCM_GETTODAY / SETTODAY / GETMAXTODAYWIDTH), first day of week, month delta,
 *    colors (MCSC_*), day state (MCS_DAYSTATE / MCM_SETDAYSTATE), border (MCM_GETBORDER / SETBORDER),
 *    Unicode format, font (WM_SETFONT / WM_GETFONT).
 *  - Hit-testing (MCM_HITTEST V1 and Vista sizes) and mouse selection with MCN_SELCHANGE / MCN_SELECT.
 */
#include "ui.h"
#include "controls_ref.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cstdio>
#include <vector>

using namespace tt_ui;

namespace {

enum {
    MCS_DAYSTATE = 0x0001, MCS_MULTISELECT = 0x0002, MCS_WEEKNUMBERS = 0x0004,
    MCS_NOTODAYCIRCLE = 0x0008, MCS_NOTODAY = 0x0010, MCS_NOTRAILINGDATES = 0x0040,
    MCS_SHORTDAYSOFWEEK = 0x0080, MCS_NOSELCHANGEONNAV = 0x0100,
};
enum { GMR_VISIBLE = 0, GMR_DAYSTATE = 1 };
enum { GDTR_MIN = 1, GDTR_MAX = 2 };
enum { MCSC_BACKGROUND = 0, MCSC_TEXT = 1, MCSC_TITLEBK = 2, MCSC_TITLETEXT = 3, MCSC_MONTHBK = 4, MCSC_TRAILINGTEXT = 5 };
enum { MCB_RESET = 1, MCB_SET = 2 };
enum { MCN_SELCHANGE = (UINT)-749, MCN_GETDAYSTATE = (UINT)-747, MCN_SELECT = (UINT)-746 };
enum {
    MCHT_NOWHERE = 0x00000000,
    MCHT_TITLE = 0x00010000, MCHT_TITLEMONTH = 0x00010001, MCHT_TITLEYEAR = 0x00010002,
    MCHT_TITLEBTNNEXT = 0x01010003, MCHT_TITLEBTNPREV = 0x02010003,
    MCHT_CALENDAR = 0x00020000, MCHT_CALENDARDATE = 0x00020001,
    MCHT_CALENDARDATENEXT = 0x01020001, MCHT_CALENDARDATEPREV = 0x02020001,
    MCHT_CALENDARDAY = 0x00020002, MCHT_CALENDARWEEKNUM = 0x00020003,
    MCHT_TODAYLINK = 0x00030000,
};

struct SYSTEMTIME {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME) == 16, "SYSTEMTIME ABI");

struct MCHITTESTINFO_ {
    UINT cbSize;
    POINT pt;
    UINT uHit;
    SYSTEMTIME st;
    RECT rc;
    int iOffset;
    int iRow;
    int iCol;
};
constexpr size_t MCHITTESTINFO_V1_SZ = offsetof(MCHITTESTINFO_, rc);
static_assert(MCHITTESTINFO_V1_SZ == 32, "MCHITTESTINFO_V1_SIZE ABI");
static_assert(sizeof(MCHITTESTINFO_) == 60, "MCHITTESTINFO ABI");

struct NMSELCHANGE_ {
    NMHDR_ nmhdr;
    SYSTEMTIME stSelStart;
    SYSTEMTIME stSelEnd;
};

struct STYLESTRUCT_ { DWORD styleOld, styleNew; };

bool is_leap(int y) { return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0); }
int days_in_month(int y, int m)
{
    static const int d[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (m < 1 || m > 12) return 0;
    return m == 2 && is_leap(y) ? 29 : d[m - 1];
}
/* Sakamoto's algorithm: 0 = Sunday .. 6 = Saturday */
int day_of_week(int y, int m, int d)
{
    static const int t[12] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 };
    if (m < 1 || m > 12) return 0;
    if (m < 3) y--;
    return ((y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7 + 7) % 7;
}
int64_t date_to_serial(int y, int m, int d)
{
    return tt_days_from_civil(y, m, d);
}
SYSTEMTIME serial_to_date(int64_t z)
{
    int64_t y64 = 0;
    int m = 0, d = 0;
    tt_civil_from_days(z, &y64, &m, &d);
    int y = (int)y64;
    SYSTEMTIME st = {};
    st.wYear = (WORD)y; st.wMonth = (WORD)m; st.wDay = (WORD)d;
    st.wDayOfWeek = (WORD)day_of_week(y, m, d);
    return st;
}
bool valid_date(const SYSTEMTIME &st)
{
    return st.wYear >= 1601 && st.wYear <= 9999 && st.wMonth >= 1 && st.wMonth <= 12 &&
           st.wDay >= 1 && st.wDay <= days_in_month(st.wYear, st.wMonth);
}
int cmp_date(const SYSTEMTIME &a, const SYSTEMTIME &b)
{
    if (a.wYear != b.wYear) return a.wYear < b.wYear ? -1 : 1;
    if (a.wMonth != b.wMonth) return a.wMonth < b.wMonth ? -1 : 1;
    if (a.wDay != b.wDay) return a.wDay < b.wDay ? -1 : 1;
    return 0;
}
void add_months(int &y, int &m, int delta)
{
    int64_t total = (int64_t)y * 12 + (m - 1) + (int64_t)delta;
    if (total < 1601LL * 12) total = 1601LL * 12;
    if (total > 9999LL * 12 + 11) total = 9999LL * 12 + 11;
    y = (int)(total / 12);
    m = (int)(total % 12) + 1;
}
SYSTEMTIME local_today()
{
    typedef void (WINAPI *glt_t)(SYSTEMTIME *);
    static void *slot_; glt_t const glt = (glt_t)tt_cached_builtin(&slot_, "kernel32", "GetLocalTime");
    SYSTEMTIME st = {};
    if (glt) glt(&st);
    if (!valid_date(st)) { st.wYear = 2026; st.wMonth = 1; st.wDay = 1; st.wHour = st.wMinute = st.wSecond = st.wMilliseconds = 0; }
    st.wDayOfWeek = (WORD)day_of_week(st.wYear, st.wMonth, st.wDay);
    return st;
}

struct monthcal : tt::ctl_base {
    HWND hwnd = nullptr;
    HANDLE font = nullptr;
    bool unicode = true;
    SYSTEMTIME today = {};
    SYSTEMTIME sel_start = {}, sel_end = {};
    SYSTEMTIME min_date = {}, max_date = {};
    DWORD range_flags = 0;
    int view_year = 2026, view_month = 1;
    int max_sel = 1;
    int month_delta = 0;
    int first_dow = 6;       /* 0 = Mon .. 6 = Sun (Windows default for en-US: Sunday = 6) */
    bool first_dow_custom = false;
    int border = 6;
    int cols = 1, rows = 1;
    int cal_w = 176, cal_h = 140;
    int title_h = 26, dow_h = 18, row_h = 15, col_w = 24, today_h = 20;
    DWORD colors[6] = {};
    std::vector<DWORD> day_states;
    bool mouse_down = false;
    SYSTEMTIME down_date = {};
};

DWORD mc_style(const monthcal *m) { return style_of(m->hwnd); }

void init_colors(monthcal *m)
{
    m->colors[MCSC_BACKGROUND]   = syscolor(COLOR_WINDOW);
    m->colors[MCSC_TEXT]         = syscolor(COLOR_WINDOWTEXT);
    m->colors[MCSC_TITLEBK]      = syscolor(COLOR_ACTIVECAPTION);
    m->colors[MCSC_TITLETEXT]    = syscolor(COLOR_CAPTIONTEXT);
    m->colors[MCSC_MONTHBK]      = syscolor(COLOR_WINDOW);
    m->colors[MCSC_TRAILINGTEXT] = syscolor(COLOR_GRAYTEXT);
}

void compute_metrics(monthcal *m)
{
    int lh = font_height(m->hwnd, m->font);
    if (lh < 12) lh = 14;
    m->title_h = lh + 10;
    m->dow_h = lh + 4;
    m->row_h = lh + 2;
    m->col_w = std::max(22, lh + 8);
    m->today_h = (mc_style(m) & MCS_NOTODAY) ? 0 : (lh + 6);
    int week_col = (mc_style(m) & MCS_WEEKNUMBERS) ? m->col_w : 0;
    m->cal_w = week_col + 7 * m->col_w + 8;
    m->cal_h = m->title_h + m->dow_h + 6 * m->row_h + 4;
}

void update_grid(monthcal *m)
{
    compute_metrics(m);
    RECT rc; client_rect(m->hwnd, &rc);
    int cw = rc.right - rc.left;
    int ch = rc.bottom - rc.top - m->today_h;
    int c = (cw > 0 && m->cal_w > 0) ? std::max(1, cw / m->cal_w) : 1;
    int r = (ch > 0 && m->cal_h > 0) ? std::max(1, ch / m->cal_h) : 1;
    if (c * r > 12) {
        if (r > 12) r = 12;
        c = std::max(1, 12 / r);
    }
    m->cols = c;
    m->rows = r;
}

int visible_months(const monthcal *m) { return std::max(1, m->cols * m->rows); }

int locale_first_dow()
{
    typedef int (WINAPI *gli_t)(DWORD, DWORD, char *, int);
    static void *s_gli;
    auto pGli = (gli_t)tt_cached_builtin(&s_gli, "kernel32", "GetLocaleInfoA");
    char b[16] = {};
    if (pGli && pGli(0x0400 /* LOCALE_USER_DEFAULT */, 0x100C /* LOCALE_IFIRSTDAYOFWEEK */, b, sizeof b) > 0) {
        int v = atoi(b);
        if (v >= 0 && v <= 6) return v;
    }
    return 6;
}

/* Convert Windows first_dow (0=Mon..6=Sun) to Sunday-based (0=Sun..6=Sat) */
int first_dow_sun(const monthcal *m)
{
    int fd = (m->first_dow >= 0 && m->first_dow <= 6) ? m->first_dow : 6;
    return (fd + 1) % 7;
}

/* First date shown in a calendar cell grid (row 0, col 0) for (year, month) */
int64_t month_grid_start(const monthcal *m, int y, int mo)
{
    int dow1 = day_of_week(y, mo, 1);
    int lead = (dow1 - first_dow_sun(m) + 7) % 7;
    if (lead == 0) lead = 7;   /* Windows shows a full leading week when the 1st falls on col 0 (monthcal.c:1145) */
    return date_to_serial(y, mo, 1) - lead;
}

void send_sel_notify(monthcal *m, UINT code)
{
    NMSELCHANGE_ nm = {};
    nm.stSelStart = m->sel_start;
    nm.stSelStart.wDayOfWeek = 0;
    if (mc_style(m) & MCS_MULTISELECT) {
        nm.stSelEnd = m->sel_end;
        nm.stSelEnd.wDayOfWeek = 0;
    }
    notify(m->hwnd, &nm.nmhdr, code);
}

UINT hit_test(monthcal *m, MCHITTESTINFO_ *hi)
{
    RECT rc; client_rect(m->hwnd, &rc);
    POINT pt = hi->pt;
    hi->uHit = MCHT_NOWHERE;
    memset(&hi->st, 0, sizeof hi->st);
    bool extended = hi->cbSize >= sizeof(MCHITTESTINFO_);
    auto nowhere = [&]() -> UINT {
        if (extended) hi->rc = rc;
        return MCHT_NOWHERE;
    };

    if (pt.x < rc.left || pt.x >= rc.right || pt.y < rc.top || pt.y >= rc.bottom)
        return nowhere();

    int cw = rc.right - rc.left, ch = rc.bottom - rc.top;
    int grid_w = m->cols * m->cal_w;
    int grid_h = m->rows * m->cal_h;
    int x_off = std::max(0, (cw - grid_w) / 2);
    int y_off = std::max(0, (ch - m->today_h - grid_h) / 2);

    if (!(mc_style(m) & MCS_NOTODAY) && pt.y >= y_off + grid_h && pt.y < rc.bottom) {
        hi->uHit = MCHT_TODAYLINK;
        hi->st = m->today;
        if (extended) { hi->iOffset = -1; hi->iRow = -1; hi->iCol = -1; hi->rc = { rc.left, y_off + grid_h, rc.right, rc.bottom }; }
        return hi->uHit;
    }

    if (pt.x < x_off || pt.x >= x_off + grid_w || pt.y < y_off || pt.y >= y_off + grid_h)
        return nowhere();

    int gx = (pt.x - x_off) / m->cal_w;
    int gy = (pt.y - y_off) / m->cal_h;
    if (gx < 0 || gx >= m->cols || gy < 0 || gy >= m->rows)
        return nowhere();

    int idx = gy * m->cols + gx;
    int lx = (pt.x - x_off) - gx * m->cal_w;
    int ly = (pt.y - y_off) - gy * m->cal_h;
    int y = m->view_year, mo = m->view_month;
    add_months(y, mo, idx);

    if (ly < m->title_h) {
        int btn_l = 4, btn_w = 18;
        int mid_l = btn_l + btn_w + 4, mid_r = m->cal_w - btn_l - btn_w - 4;
        int mid_c = (mid_l + mid_r) / 2;
        if (lx < btn_l || lx >= m->cal_w - btn_l) hi->uHit = MCHT_TITLE;
        else if (idx == 0 && lx < btn_l + btn_w) hi->uHit = MCHT_TITLEBTNPREV;
        else if (idx == visible_months(m) - 1 && lx >= m->cal_w - btn_l - btn_w) hi->uHit = MCHT_TITLEBTNNEXT;
        else if (lx < mid_l || lx >= mid_r) hi->uHit = MCHT_TITLE;
        else if (lx < mid_c - 2) hi->uHit = MCHT_TITLEMONTH;
        else if (lx < mid_c + 2) hi->uHit = MCHT_TITLE;
        else hi->uHit = MCHT_TITLEYEAR;
        if (extended) {
            hi->iOffset = idx; hi->iRow = -1; hi->iCol = -1;
            hi->rc = { x_off + gx * m->cal_w, y_off + gy * m->cal_h, x_off + (gx + 1) * m->cal_w, y_off + gy * m->cal_h + m->title_h };
        }
        return hi->uHit;
    }

    int week_w = (mc_style(m) & MCS_WEEKNUMBERS) ? m->col_w : 0;
    int grid_x = lx - 4 - week_w;
    if (ly < m->title_h + m->dow_h) {
        if (grid_x >= 0 && grid_x < 7 * m->col_w) {
            hi->uHit = MCHT_CALENDARDAY;
            hi->st.wDayOfWeek = (WORD)((first_dow_sun(m) + grid_x / m->col_w) % 7);
            if (extended) { hi->iOffset = idx; hi->iRow = -1; hi->iCol = grid_x / m->col_w; }
        } else {
            hi->uHit = MCHT_CALENDAR;
            if (extended) { hi->iOffset = idx; hi->iRow = -1; hi->iCol = -1; }
        }
        return hi->uHit;
    }

    int row = (ly - m->title_h - m->dow_h) / m->row_h;
    if (row < 0 || row >= 6) {
        hi->uHit = MCHT_CALENDAR;
        if (extended) { hi->iOffset = idx; hi->iRow = -1; hi->iCol = -1; }
        return hi->uHit;
    }
    if (week_w && lx >= 4 && lx < 4 + week_w) {
        hi->uHit = MCHT_CALENDARWEEKNUM;
        if (extended) { hi->iOffset = idx; hi->iRow = row; hi->iCol = -1; }
        return hi->uHit;
    }
    int col = grid_x >= 0 ? grid_x / m->col_w : -1;
    if (col < 0 || col >= 7) {
        hi->uHit = MCHT_CALENDAR;
        if (extended) { hi->iOffset = idx; hi->iRow = -1; hi->iCol = -1; }
        return hi->uHit;
    }

    int64_t serial = month_grid_start(m, y, mo) + (int64_t)(row * 7 + col);
    SYSTEMTIME cell = serial_to_date(serial);
    hi->st = cell;
    if (cell.wYear < y || (cell.wYear == y && cell.wMonth < mo)) {
        hi->uHit = (idx == 0) ? MCHT_CALENDARDATEPREV : MCHT_CALENDAR;
    } else if (cell.wYear > y || (cell.wYear == y && cell.wMonth > mo)) {
        hi->uHit = (idx == visible_months(m) - 1) ? MCHT_CALENDARDATENEXT : MCHT_CALENDAR;
    } else {
        hi->uHit = MCHT_CALENDARDATE;
    }
    if (extended) {
        hi->iOffset = idx; hi->iRow = row; hi->iCol = col;
        int cx0 = x_off + gx * m->cal_w + 4 + week_w + col * m->col_w;
        int cy0 = y_off + gy * m->cal_h + m->title_h + m->dow_h + row * m->row_h;
        hi->rc = { cx0, cy0, cx0 + m->col_w, cy0 + m->row_h };
    }
    return hi->uHit;
}

void paint(monthcal *m, HDC dc)
{
    gdi g(dc);
    RECT rc; client_rect(m->hwnd, &rc);
    g.fill_color(rc, m->colors[MCSC_BACKGROUND]);
    HANDLE of = g.select(m->font ? m->font : default_font());
    g.mode(1);

    static const char *const months[12] = {
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December"
    };
    static const char *const dows[7] = { "Su", "Mo", "Tu", "We", "Th", "Fr", "Sa" };
    int week_w = (mc_style(m) & MCS_WEEKNUMBERS) ? m->col_w : 0;

    for (int gy = 0; gy < m->rows; gy++) {
        for (int gx = 0; gx < m->cols; gx++) {
            int idx = gy * m->cols + gx;
            int y = m->view_year, mo = m->view_month;
            add_months(y, mo, idx);
            int x0 = gx * m->cal_w, y0 = gy * m->cal_h;
            RECT cal = { x0, y0, x0 + m->cal_w, y0 + m->cal_h };
            g.fill_color(cal, m->colors[MCSC_MONTHBK]);

            RECT title = { x0, y0, x0 + m->cal_w, y0 + m->title_h };
            g.fill_color(title, m->colors[MCSC_TITLEBK]);
            g.fg(m->colors[MCSC_TITLETEXT]);
            char hdr[64];
            snprintf(hdr, sizeof hdr, "%s %d", months[mo - 1], y);
            std::u16string whdr;
            for (const char *p = hdr; *p; p++) whdr.push_back((char16_t)(unsigned char)*p);
            g.text(whdr, title, 0x25 /* DT_SINGLELINE | DT_VCENTER | DT_CENTER */);

            g.fg(m->colors[MCSC_TITLEBK]);
            for (int c = 0; c < 7; c++) {
                const char *dn = dows[(first_dow_sun(m) + c) % 7];
                std::u16string wdn; wdn.push_back((char16_t)dn[0]); wdn.push_back((char16_t)dn[1]);
                RECT dr = { x0 + 4 + week_w + c * m->col_w, y0 + m->title_h, x0 + 4 + week_w + (c + 1) * m->col_w, y0 + m->title_h + m->dow_h };
                g.text(wdn, dr, 0x25);
            }

            int64_t start = month_grid_start(m, y, mo);
            for (int r = 0; r < 6; r++) {
                for (int c = 0; c < 7; c++) {
                    SYSTEMTIME cell = serial_to_date(start + (int64_t)(r * 7 + c));
                    bool in_mo = (cell.wYear == y && cell.wMonth == mo);
                    if (!in_mo && (mc_style(m) & MCS_NOTRAILINGDATES)) continue;
                    RECT cr = { x0 + 4 + week_w + c * m->col_w, y0 + m->title_h + m->dow_h + r * m->row_h,
                                x0 + 4 + week_w + (c + 1) * m->col_w, y0 + m->title_h + m->dow_h + (r + 1) * m->row_h };
                    bool sel = cmp_date(cell, m->sel_start) >= 0 && cmp_date(cell, m->sel_end) <= 0;
                    if (sel && in_mo) {
                        g.fill_color(cr, m->colors[MCSC_TITLEBK]);
                        g.fg(m->colors[MCSC_TITLETEXT]);
                    } else {
                        g.fg(in_mo ? m->colors[MCSC_TEXT] : m->colors[MCSC_TRAILINGTEXT]);
                    }
                    char db[8]; snprintf(db, sizeof db, "%d", (int)cell.wDay);
                    std::u16string wdb; for (const char *p = db; *p; p++) wdb.push_back((char16_t)*p);
                    g.text(wdb, cr, 0x25);
                }
            }
        }
    }
    if (!(mc_style(m) & MCS_NOTODAY)) {
        RECT tr = { rc.left + 4, m->rows * m->cal_h, rc.right, rc.bottom };
        g.fg(m->colors[MCSC_TEXT]);
        char tb[64];
        snprintf(tb, sizeof tb, "Today: %d/%d/%d", (int)m->today.wMonth, (int)m->today.wDay, (int)m->today.wYear);
        std::u16string wtb; for (const char *p = tb; *p; p++) wtb.push_back((char16_t)*p);
        g.text(wtb, tr, 0x24 /* DT_SINGLELINE | DT_VCENTER */);
    }
    g.select(of);
}

void mc_repaint(HWND h)
{
    UI("user32", RedrawWindow, BOOL (WINAPI *)(HWND, const RECT *, HANDLE, UINT));
    if (RedrawWindow_) {
        RedrawWindow_(h, nullptr, nullptr, 0x0008 | 0x0800 /* RDW_VALIDATE | RDW_NOFRAME */);
        RedrawWindow_(h, nullptr, nullptr, 0x0001 | 0x0100 /* RDW_INVALIDATE | RDW_UPDATENOW */);
    } else {
        invalidate(h);
        update_window(h);
    }
}

LRESULT WINAPI monthcal_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<monthcal> ref = tt::ctl_pin<monthcal>(h);
    monthcal *m = ref.get();
    if (!m && msg != 0x0081) return defproc(h, msg, wp, lp);
    switch (msg) {
    case 0x0081: {   /* WM_NCCREATE */
        m = tt::ctl_attach<monthcal>(h);
        if (!m) return FALSE;
        ref = tt::ctl_pin<monthcal>(h);
        m->hwnd = h;
        return defproc(h, msg, wp, lp);
    }
    case 0x0001: {   /* WM_CREATE */
        bool uni = parent_unicode(h);
        if (!ref.alive()) return -1;
        m->unicode = uni;
        if (HWND p = parent_of(h)) {
            HANDLE f = (HANDLE)send(p, 0x0031 /* WM_GETFONT */, 0, 0);
            if (!ref.alive()) return -1;
            m->font = f;
        }
        m->today = local_today();
        m->sel_start = m->sel_end = m->today;
        m->view_year = m->today.wYear;
        m->view_month = m->today.wMonth;
        m->max_sel = (mc_style(m) & MCS_MULTISELECT) ? 7 : 1;
        m->first_dow = locale_first_dow();
        init_colors(m);
        update_grid(m);
        return 0;
    }
    case 0x0082: tt::ctl_detach<monthcal>(h); return defproc(h, msg, wp, lp);
    case 0x0014: return 1;   /* WM_ERASEBKGND */
    case 0x031A: invalidate(h); return 0;   /* WM_THEMECHANGED */
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(m, dc); }); return 0;
    case 0x0005: update_grid(m); invalidate(h); return 0;   /* WM_SIZE */
    case 0x0030: m->font = (HANDLE)wp; update_grid(m); if (UI_LOWORD(lp)) invalidate(h); return 0;   /* WM_SETFONT */
    case 0x0031: return (LRESULT)m->font;   /* WM_GETFONT */
    case 0x007C: {   /* WM_STYLECHANGING: MCS_DAYSTATE and MCS_MULTISELECT cannot be toggled after creation */
        if ((int)wp == -16 /* GWL_STYLE */ && lp && tt_mem_writable((void *)lp, sizeof(STYLESTRUCT_))) {
            STYLESTRUCT_ ss;
            memcpy(&ss, (const void *)lp, sizeof ss);
            constexpr DWORD frozen = MCS_DAYSTATE | MCS_MULTISELECT;
            ss.styleNew = (ss.styleNew & ~frozen) | (ss.styleOld & frozen);
            memcpy((void *)lp, &ss, sizeof ss);
        }
        return 0;
    }
    case 0x007D: update_grid(m); invalidate(h); return 0;   /* WM_STYLECHANGED */
    case 0x0201: {   /* WM_LBUTTONDOWN */
        MCHITTESTINFO_ hi = {};
        hi.cbSize = MCHITTESTINFO_V1_SZ;
        hi.pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        UINT hit = hit_test(m, &hi);
        if (hit == MCHT_CALENDARDATE || hit == MCHT_CALENDARDATEPREV || hit == MCHT_CALENDARDATENEXT) {
            m->mouse_down = true;
            m->down_date = hi.st;
            if (mc_style(m) & MCS_MULTISELECT) {
                bool changed = cmp_date(m->sel_start, hi.st) != 0 || cmp_date(m->sel_end, hi.st) != 0;
                m->sel_start = m->sel_end = hi.st;
                if (changed) {
                    send_sel_notify(m, MCN_SELCHANGE);
                    if (!ref.alive()) return 0;
                }
            }
            invalidate(h);
        } else if (hit == MCHT_TODAYLINK) {
            UI("user32", SetCapture, HWND (WINAPI *)(HWND));
            UI("user32", ReleaseCapture, BOOL (WINAPI *)());
            if (SetCapture_) SetCapture_(h);
            if (!ref.alive()) return 0;
            if (ReleaseCapture_) ReleaseCapture_();
            if (!ref.alive()) return 0;
            m->sel_start = m->sel_end = m->today;
            if (valid_date(m->today)) { m->view_year = m->today.wYear; m->view_month = m->today.wMonth; }
            send_sel_notify(m, MCN_SELCHANGE);
            if (!ref.alive()) return 0;
            send_sel_notify(m, MCN_SELECT);
            if (!ref.alive()) return 0;
            mc_repaint(h);
        } else if (hit == MCHT_TITLEBTNPREV || hit == MCHT_TITLEBTNNEXT) {
            int step = m->month_delta > 0 ? m->month_delta : visible_months(m);
            add_months(m->view_year, m->view_month, hit == MCHT_TITLEBTNPREV ? -step : step);
            invalidate(h);
        }
        return 0;
    }
    case 0x0202: {   /* WM_LBUTTONUP */
        if (m->mouse_down) {
            m->mouse_down = false;
            if (mc_style(m) & MCS_MULTISELECT) {
                send_sel_notify(m, MCN_SELECT);
                if (!ref.alive()) return 0;
            } else {
                bool changed = cmp_date(m->sel_start, m->down_date) != 0;
                m->sel_start = m->sel_end = m->down_date;
                if (changed) {
                    send_sel_notify(m, MCN_SELCHANGE);
                    if (!ref.alive()) return 0;
                }
                send_sel_notify(m, MCN_SELECT);
                if (!ref.alive()) return 0;
            }
            invalidate(h);
        }
        return 0;
    }

    case 0x1001: {   /* MCM_GETCURSEL */
        if ((mc_style(m) & MCS_MULTISELECT) || !lp || !tt_mem_writable((void *)lp, sizeof(SYSTEMTIME))) return FALSE;
        memcpy((void *)lp, &m->sel_start, sizeof(SYSTEMTIME));
        return TRUE;
    }
    case 0x1002: {   /* MCM_SETCURSEL */
        if ((mc_style(m) & MCS_MULTISELECT) || !lp || !tt_mem_readable((const void *)lp, sizeof(SYSTEMTIME))) return FALSE;
        SYSTEMTIME st;
        memcpy(&st, (const void *)lp, sizeof st);
        if (!valid_date(st)) return FALSE;
        if (cmp_date(st, m->sel_start) != 0) {
            if ((m->range_flags & GDTR_MIN) && cmp_date(st, m->min_date) < 0) return FALSE;
            if ((m->range_flags & GDTR_MAX) && cmp_date(st, m->max_date) > 0) return FALSE;
        }
        st.wDayOfWeek = (WORD)day_of_week(st.wYear, st.wMonth, st.wDay);
        m->sel_start = m->sel_end = st;
        m->view_year = st.wYear; m->view_month = st.wMonth;
        mc_repaint(h);
        return TRUE;
    }
    case 0x1003: return m->max_sel;   /* MCM_GETMAXSELCOUNT */
    case 0x1004: {   /* MCM_SETMAXSELCOUNT */
        if (!(mc_style(m) & MCS_MULTISELECT) || (int)wp < 1) return FALSE;
        m->max_sel = (int)wp;
        return TRUE;
    }
    case 0x1005: {   /* MCM_GETSELRANGE */
        if (!(mc_style(m) & MCS_MULTISELECT) || !lp || !tt_mem_writable((void *)lp, 2 * sizeof(SYSTEMTIME))) return FALSE;
        SYSTEMTIME out[2] = { m->sel_start, m->sel_end };
        memcpy((void *)lp, out, sizeof out);
        return TRUE;
    }
    case 0x1006: {   /* MCM_SETSELRANGE */
        if (!(mc_style(m) & MCS_MULTISELECT) || !lp || !tt_mem_readable((const void *)lp, 2 * sizeof(SYSTEMTIME))) return FALSE;
        SYSTEMTIME in[2];
        memcpy(in, (const void *)lp, sizeof in);
        if (!valid_date(in[0]) || !valid_date(in[1])) return FALSE;
        SYSTEMTIME a = in[0], b = in[1];
        if (cmp_date(a, b) > 0) std::swap(a, b);
        int64_t span = date_to_serial(b.wYear, b.wMonth, b.wDay) - date_to_serial(a.wYear, a.wMonth, a.wDay) + 1;
        if (span > m->max_sel) return FALSE;
        if (cmp_date(a, m->sel_start) != 0 || cmp_date(b, m->sel_end) != 0) {
            if ((m->range_flags & GDTR_MIN) && cmp_date(a, m->min_date) < 0) return FALSE;
            if ((m->range_flags & GDTR_MAX) && cmp_date(b, m->max_date) > 0) return FALSE;
        }
        a.wDayOfWeek = (WORD)day_of_week(a.wYear, a.wMonth, a.wDay);
        b.wDayOfWeek = (WORD)day_of_week(b.wYear, b.wMonth, b.wDay);
        a.wHour = a.wMinute = a.wSecond = a.wMilliseconds = 0;
        b.wHour = b.wMinute = b.wSecond = b.wMilliseconds = 0;
        m->sel_start = a; m->sel_end = b;
        m->view_year = a.wYear; m->view_month = a.wMonth;
        invalidate(h);
        return TRUE;
    }
    case 0x1007: {   /* MCM_GETMONTHRANGE */
        int vis = visible_months(m);
        int count = (wp == GMR_DAYSTATE) ? vis + 2 : vis;
        if (lp) {
            if (!tt_mem_writable((void *)lp, 2 * sizeof(SYSTEMTIME))) return 0;
            SYSTEMTIME out[2] = {};
            int sy = m->view_year, sm = m->view_month;
            int ey = m->view_year, em = m->view_month;
            add_months(ey, em, vis - 1);
            if (wp == GMR_DAYSTATE) {
                int64_t g0 = month_grid_start(m, sy, sm);
                int64_t g1 = month_grid_start(m, ey, em) + 41;
                out[0] = serial_to_date(g0);
                out[1] = serial_to_date(g1);
            } else {
                int fd = (sy == 1752 && sm == 9) ? 14 : 1;
                int ld = (ey == 1752 && em == 9) ? 19 : days_in_month(ey, em);
                out[0].wYear = (WORD)sy; out[0].wMonth = (WORD)sm; out[0].wDay = (WORD)fd;
                out[0].wDayOfWeek = (WORD)day_of_week(sy, sm, fd);
                out[1].wYear = (WORD)ey; out[1].wMonth = (WORD)em; out[1].wDay = (WORD)ld;
                out[1].wDayOfWeek = (WORD)day_of_week(ey, em, ld);
            }
            if (!tt_poke_copy((void *)lp, out, sizeof out)) return 0;
        }
        return count;
    }
    case 0x1008: {   /* MCM_SETDAYSTATE */
        if (!(mc_style(m) & MCS_DAYSTATE) || !lp) return FALSE;
        int need = visible_months(m) + 2;
        if (wp != (WPARAM)need) return FALSE;
        size_t bytes = (size_t)need * sizeof(DWORD);
        if (!tt_mem_readable((const void *)lp, bytes)) return FALSE;
        std::vector<DWORD> tmp;
        if (!tt::try_vec_grow(tmp, (size_t)need)) return FALSE;
        tmp.resize((size_t)need);
        if (!tt_peek_copy(tmp.data(), (const void *)lp, bytes)) return FALSE;
        m->day_states.swap(tmp);
        invalidate(h);
        return TRUE;
    }
    case 0x1009: {   /* MCM_GETMINREQRECT */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return FALSE;
        compute_metrics(m);
        RECT r = { 0, 0, m->cal_w, m->cal_h + m->today_h };
        if (!tt_poke_copy((void *)lp, &r, sizeof r)) return FALSE;
        return TRUE;
    }
    case 0x100A: {   /* MCM_SETCOLOR */
        if (wp > MCSC_TRAILINGTEXT) return (LRESULT)(DWORD)-1;
        DWORD old = m->colors[wp];
        m->colors[wp] = (DWORD)lp;
        invalidate(h);
        return (LRESULT)old;
    }
    case 0x100B: {   /* MCM_GETCOLOR */
        if (wp > MCSC_TRAILINGTEXT) return (LRESULT)(DWORD)-1;
        return (LRESULT)m->colors[wp];
    }
    case 0x100C: {   /* MCM_SETTODAY */
        if (!lp) { m->today = local_today(); mc_repaint(h); return 0; }
        if (!tt_mem_readable((const void *)lp, sizeof(SYSTEMTIME))) return 0;
        SYSTEMTIME st;
        memcpy(&st, (const void *)lp, sizeof st);
        m->today = st;
        mc_repaint(h);
        return 0;
    }
    case 0x100D: {   /* MCM_GETTODAY */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(SYSTEMTIME))) return FALSE;
        memcpy((void *)lp, &m->today, sizeof(SYSTEMTIME));
        return TRUE;
    }
    case 0x100E: {   /* MCM_HITTEST */
        if (!lp) return (LRESULT)~0u;
        if (!tt_mem_readable((const void *)lp, sizeof(UINT))) return MCHT_NOWHERE;
        UINT cb = 0;
        memcpy(&cb, (const void *)lp, sizeof cb);
        if (cb != MCHITTESTINFO_V1_SZ && cb != sizeof(MCHITTESTINFO_)) return (LRESULT)~0u;
        if (!tt_mem_writable((void *)lp, cb)) return MCHT_NOWHERE;
        MCHITTESTINFO_ hi = {};
        memcpy(&hi, (const void *)lp, cb);
        UINT res = hit_test(m, &hi);
        memcpy((void *)lp, &hi, cb);
        return res;
    }
    case 0x100F: {   /* MCM_SETFIRSTDAYOFWEEK */
        LRESULT old = (LRESULT)UI_MAKELONG((WORD)m->first_dow, m->first_dow_custom ? 1 : 0);
        int d = (int)lp;
        if (d < 0) { m->first_dow = locale_first_dow(); m->first_dow_custom = false; }
        else if (d >= 7) { m->first_dow = 6; m->first_dow_custom = true; }
        else { m->first_dow = d; m->first_dow_custom = true; }
        invalidate(h);
        return old;
    }
    case 0x1010: return (LRESULT)UI_MAKELONG((WORD)m->first_dow, m->first_dow_custom ? 1 : 0);   /* MCM_GETFIRSTDAYOFWEEK */
    case 0x1011: {   /* MCM_GETRANGE */
        if (lp) {
            if (!tt_mem_writable((void *)lp, 2 * sizeof(SYSTEMTIME))) return 0;
            SYSTEMTIME out[2];
            out[0] = (m->range_flags & GDTR_MIN) ? m->min_date : SYSTEMTIME{};
            out[1] = (m->range_flags & GDTR_MAX) ? m->max_date : SYSTEMTIME{};
            memcpy((void *)lp, out, sizeof out);
        }
        return m->range_flags;
    }
    case 0x1012: {   /* MCM_SETRANGE */
        if (!lp) { m->range_flags = 0; return TRUE; }
        if (!tt_mem_readable((const void *)lp, 2 * sizeof(SYSTEMTIME))) return FALSE;
        SYSTEMTIME in[2];
        memcpy(in, (const void *)lp, sizeof in);
        DWORD f = (DWORD)wp & (GDTR_MIN | GDTR_MAX);
        if ((f & GDTR_MIN) && !valid_date(in[0])) return FALSE;
        if ((f & GDTR_MAX) && !valid_date(in[1])) return FALSE;
        auto fix_time = [&](SYSTEMTIME &st) {
            if (st.wHour > 23 || st.wMinute > 59 || st.wSecond > 59) {
                st.wHour = m->today.wHour;
                st.wMinute = m->today.wMinute;
                st.wSecond = m->today.wSecond;
                return true;
            }
            return false;
        };
        bool wb = false;
        if (f & GDTR_MIN) wb |= fix_time(in[0]);
        if (f & GDTR_MAX) wb |= fix_time(in[1]);
        if (wb && tt_mem_writable((void *)lp, sizeof in)) memcpy((void *)lp, in, sizeof in);
        m->range_flags = f;
        if (f & GDTR_MIN) m->min_date = in[0];
        if (f & GDTR_MAX) m->max_date = in[1];
        return TRUE;
    }
    case 0x1013: return m->month_delta ? m->month_delta : visible_months(m);   /* MCM_GETMONTHDELTA */
    case 0x1014: { int o = m->month_delta; m->month_delta = (int)wp; return o; }   /* MCM_SETMONTHDELTA */
    case 0x1015: return m->cal_w;   /* MCM_GETMAXTODAYWIDTH */
    case 0x1017: return visible_months(m);   /* MCM_GETCALENDARCOUNT */
    case 0x1019: {   /* MCM_SETBORDER */
        if (wp == MCB_RESET) m->border = 6;
        else if (wp == MCB_SET) m->border = (int)lp;
        return 0;
    }
    case 0x101A: return m->border;   /* MCM_GETBORDER */
    case 0x101D: {   /* MCM_SIZERECTTOMIN */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return 0;
        compute_metrics(m);
        RECT r;
        memcpy(&r, (const void *)lp, sizeof r);
        int w = r.right - r.left, hh = r.bottom - r.top;
        int c = std::max(1, w / m->cal_w);
        int rw = std::max(1, (hh - m->today_h) / m->cal_h);
        r.right = r.left + c * m->cal_w;
        r.bottom = r.top + rw * m->cal_h + m->today_h;
        memcpy((void *)lp, &r, sizeof r);
        return 0;
    }
    case 0x2005: { bool o = m->unicode; m->unicode = wp != 0; return o; }
    case 0x2006: return m->unicode;
    }
    return defproc(h, msg, wp, lp);
}

}   // namespace

WNDPROC tt_monthcal_proc(void) { return (WNDPROC)monthcal_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_monthcal, (void *)monthcal_proc)
