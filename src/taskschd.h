/*
 * Task Scheduler: the model shared by the COM API (src/taskschd.cpp), the scheduler service and
 * schtasks.exe (src/taskschd_engine.cpp). A task is its Task Scheduler XML (schema 1.2-1.4) as an
 * element tree; src/taskschd_model.cpp parses, checks, writes and stores it.
 */
#pragma once
#include "titania.h"
#include "com.h"
#include <string>
#include <vector>

#define SCHED_S_TASK_READY           ((HRESULT)0x00041300)
#define SCHED_S_TASK_RUNNING         ((HRESULT)0x00041301)
#define SCHED_S_TASK_DISABLED        ((HRESULT)0x00041302)
#define SCHED_S_TASK_HAS_NOT_RUN     ((HRESULT)0x00041303)
#define SCHED_S_TASK_NO_MORE_RUNS    ((HRESULT)0x00041304)
#define SCHED_S_TASK_NOT_SCHEDULED   ((HRESULT)0x00041305)
#define SCHED_S_TASK_TERMINATED      ((HRESULT)0x00041306)
#define SCHED_E_TASK_NOT_RUNNING     ((HRESULT)0x8004130B)
#define SCHED_E_SERVICE_NOT_RUNNING  ((HRESULT)0x80041315)
#define SCHED_E_UNEXPECTEDNODE       ((HRESULT)0x80041316)
#define SCHED_E_NAMESPACE            ((HRESULT)0x80041317)
#define SCHED_E_INVALIDVALUE         ((HRESULT)0x80041318)
#define SCHED_E_MISSINGNODE          ((HRESULT)0x80041319)
#define SCHED_E_MALFORMEDXML         ((HRESULT)0x8004131A)
#define SCHED_E_TASK_DISABLED        ((HRESULT)0x80041326)
#define SCHED_E_START_ON_DEMAND      ((HRESULT)0x80041328)
#define SCHED_E_INVALID_TASK_HASH    ((HRESULT)0x80041321)   /* the task's file changed outside the Task Scheduler */
#define TS_HR_WIN32(e)               ((HRESULT)(0x80070000u | (DWORD)(e)))

namespace ts {

constexpr const char *TASK_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task";
constexpr size_t MAX_TASK_FILE = 1 << 20;   /* H4: task XML is a few KB; larger files and strings are refused */

/* an XML element; text is the content of a leaf. Shared between a definition and the COM objects
 * that look at its parts (reference counted; parent is weak and cleared when the parent goes). */
struct Node {
    std::string name, text;
    std::vector<std::pair<std::string, std::string>> attrs;
    std::vector<Node *> kids;
    Node *parent = nullptr;
    LONG refs = 1;
};
Node *node_new(const std::string &name);
void node_ref(Node *n);
void node_unref(Node *n);
Node *node_clone(const Node *n);
/* every tree access holds this lock (COM objects of one definition may be used from several threads) */
extern pthread_mutex_t tree_lock;

/* "A/B/C" below n; create: missing elements are made (in schema order) */
Node *find(Node *n, const std::string &path, bool create = false);
std::string text(Node *n, const std::string &path, const char *def = "");
bool has(Node *n, const std::string &path);
void set_text(Node *n, const std::string &path, const std::string &v);
void remove(Node *n, const std::string &path);
void detach(Node *n);                                       /* from its parent (drops the parent's reference) */
void insert(Node *parent, Node *kid);                       /* takes kid's reference; schema order */
const std::string *attr(const Node *n, const char *name);
void set_attr(Node *n, const char *name, const std::string &v);

/* the XML of a task: parse (UTF-8), check against the task schema, write (UTF-8) */
HRESULT parse_task(const std::string &xml, Node **out);
HRESULT parse_fragment(const std::string &xml, const char *root, Node **out);   /* put_XmlText of a part */
HRESULT check_task(Node *task);
std::string write_xml(const Node *n, bool decl = true);
std::string utf16_file_to_utf8(const std::vector<uint8_t> &b);   /* BOM / encoding of a file */

/* values */
bool parse_bool(const std::string &s, bool *v);
bool parse_duration(const std::string &s, int64_t *secs);   /* ISO 8601 PnYnMnDTnHnMnS */
bool parse_time(const std::string &s, int64_t *t);          /* xs:dateTime, local without a zone */
int64_t wall_time(int Y, int M, int D, int h, int m, int s);   /* local; an impossible one rolls over */
bool parse_systime(const WORD st[8], int64_t *t);           /* a SYSTEMTIME, local; false: not a date Windows has */
std::string format_time(int64_t t);                         /* local, "YYYY-MM-DDTHH:MM:SS" */
int days_in_month(int year, int month);                     /* month 1-12 */
double to_date(int64_t t);                                  /* OLE DATE, local */

/* trigger kinds (TASK_TRIGGER_TYPE2) of an element of <Triggers> */
enum { TT_EVENT = 0, TT_TIME = 1, TT_DAILY = 2, TT_WEEKLY = 3, TT_MONTHLY = 4, TT_MONTHLYDOW = 5, TT_IDLE = 6,
       TT_REGISTRATION = 7, TT_BOOT = 8, TT_LOGON = 9, TT_SESSION = 11, TT_CUSTOM = 12 };
int trigger_type(const Node *t);
/* the first time the trigger fires after `after` (time and calendar triggers); TS_NEVER is later than every time (bug: 0
 * and -1 stood for "never" and "no such time", and both are times) */
constexpr int64_t TS_NEVER = INT64_MAX;
int64_t next_fire(Node *trigger, int64_t after, bool starts_only = false, bool disabled = false);   /* starts_only: without the repetitions; disabled: of a disabled one too */

/* ---- the store: <prefix>/drive_c/windows/system32/Tasks, state in <prefix>/tasksched ---- */
std::string tasks_dir(void);
std::string state_dir(const char *sub);
/* a path as the API takes it ("\A\B", "B" relative to base "\A"): canonical components or an error */
HRESULT split_path(const std::string &base, const std::string &path, std::vector<std::string> *parts);
std::string join_path(const std::vector<std::string> &parts);   /* "\A\B", "\" for none */
/* the host path of parts (case-insensitive; real case written back into parts) or "" */
std::string host_path(std::vector<std::string> &parts, bool *is_dir);
HRESULT load_task(const std::string &host, Node **out);
bool save_task(const std::string &host, Node *task);
void list_dir(const std::string &host, std::vector<std::string> *dirs, std::vector<std::string> *files);

/* elevated: registered by a full administrator (H2), the only kind of task that may run with the elevated token;
 * registered: when (StartWhenAvailable makes up a run missed since then); hash: of the task's file as the scheduler
 * wrote it (empty: a task registered before hashes were kept, taken as it is) */
struct TaskState { int64_t last_run = 0; HRESULT result = SCHED_S_TASK_HAS_NOT_RUN; LONG missed = 0; std::string sd; bool elevated = false; int64_t registered = 0; std::string hash, hash_prev; };
/* held around every read-modify-write of a task's state (the service, the API and the engine: one lock file, flock,
 * across processes and threads; never nested): no lost update (review 168 L4) */
struct StateLock { int fd; StateLock(); ~StateLock(); StateLock(const StateLock &) = delete; StateLock &operator=(const StateLock &) = delete; };
TaskState load_state(const std::string &task_path);
bool save_state(const std::string &task_path, const TaskState &s);
void drop_state(const std::string &task_path);
std::string folder_sd(const std::string &folder_path);
bool set_folder_sd(const std::string &folder_path, const std::string &sddl);

struct Instance { std::string guid, path, action; DWORD pid = 0; int64_t start = 0; };
std::vector<Instance> instances(const std::string &path_or_all);   /* running, from the scheduler's records */

/* every task (path, tree) below the root; the caller unrefs the trees */
void all_tasks(std::vector<std::pair<std::string, Node *>> *out);
/* <prefix>/tasksched/armed: some enabled task has a trigger the scheduler watches in a session */
void update_armed(void);
bool watched_trigger(Node *task);

/* what the API and schtasks.exe share (src/taskschd.cpp) */
HRESULT register_task(const std::string &base, const std::string &name, Node *task, LONG flags, const std::string &user, int logon,
                      const std::string &sddl, std::string *path_out,
                      bool check_creds = false, bool has_pw = false, const std::string &pw = "");
HRESULT delete_task(const std::string &base, const std::string &name);
HRESULT run_task(const std::string &path, LONG flags, const std::vector<std::string> &args, std::string *guid);
HRESULT stop_task(const std::string &path);
std::string canonical_service_account(const std::string &user, const WCHAR **logon_name = nullptr);
bool service_account(const std::string &user);          /* SYSTEM, LocalService, NetworkService (name or SID) */
HRESULT check_logon_creds(const std::string &user, bool has_pw, const std::string &pw);
HRESULT may_change(const std::string &task_path);       /* H2: E_ACCESSDENIED for a caller that may not change it */

/* ---- the scheduler service (src/taskschd_engine.cpp) ---- */
/* one request line to the scheduler, its reply ("" when it cannot be reached); start: demand-start it */
std::string request(const std::string &line, bool start);
DWORD engine_pid(void);

} // namespace ts
