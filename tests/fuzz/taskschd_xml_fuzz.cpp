/* Task Scheduler XML, ISO-8601 duration/datetime, and calendar trigger schedule parser
 * (src/taskschd_model.cpp): exercises utf16_file_to_utf8, parse_doc, parse_task,
 * parse_fragment, write_xml, parse_duration, parse_time, next_fire (Time/Daily/Weekly/
 * Monthly/MonthlyDOW triggers with repetitions), and split_path on exact-sized buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "taskschd_model.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    int64_t after_off = (int32_t)in.u32();
    if (in.n > 32768) in.n = 32768;

    std::vector<uint8_t> raw(in.p, in.p + in.n);
    std::string xml = (mode & 1) ? ts::utf16_file_to_utf8(raw)
                                 : std::string((const char *)in.p, in.n);

    /* 1. Full task XML parse + schema check + write_xml + next_fire on all triggers */
    ts::Node *task = nullptr;
    if (ts::parse_task(xml, &task) == S_OK && task) {
        ts::write_xml(task, true);
        ts::watched_trigger(task);
        if (ts::Node *tr = ts::find(task, "Triggers")) {
            time_t after = (time_t)1700000000LL + (time_t)after_off;
            for (ts::Node *k : tr->kids) {
                ts::next_fire(k, after, (mode & 2) != 0);
            }
        }
        ts::node_unref(task);
    }

    /* 2. Direct fragment parse + next_fire (CalendarTrigger / TimeTrigger) */
    if ((mode & 4) && !xml.empty()) {
        ts::Node *frag = nullptr;
        const char *root = (mode & 8) ? "CalendarTrigger" : "TimeTrigger";
        if (ts::parse_fragment(xml, root, &frag) == S_OK && frag) {
            time_t after = (time_t)1700000000LL + (time_t)after_off;
            ts::next_fire(frag, after, false);
            ts::write_xml(frag, false);
            ts::node_unref(frag);
        }
    }

    /* 3. Direct ISO-8601 duration, xs:dateTime, and task path parsers */
    if (!xml.empty() && xml.size() <= 512) {
        int64_t secs = 0;
        ts::parse_duration(xml, &secs);
        time_t t = 0;
        if (ts::parse_time(xml, &t)) {
            ts::format_time(t);
            ts::to_date(t);
        }
        std::vector<std::string> parts;
        ts::split_path("\\Base", xml, &parts);
    }
    return 0;
}
