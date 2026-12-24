#pragma once
/* The Recycle Bin on the host: the desktop's trash (XDG trash spec 1.0), src/shell_fileop.cpp. Its rules for what goes where are there;
 * who counts or empties the bin asks for the same folders. */
#include <string>
#include <vector>

struct tt_trash { std::string dir /* with files/ and info/ */, top /* what a relative Path= in info/ belongs to; "" in the home trash */; };
/* the home trash (which need not be there) and the one that is there on the disk of folder; none with TITANIA_TRASH=0. Nothing is made.
 * shortcut: not those of disks mounted below folder, when a prefix has some */
std::vector<tt_trash> tt_trash_places(const std::string &folder);
