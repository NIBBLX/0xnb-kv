#pragma once

#include "oxnb/kv/common.hpp"

#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace oxnb::kv {

enum AclPerm : uint32_t {
    kAclRead  = 1U << 0,
    kAclWrite = 1U << 1,
    kAclAdmin = 1U << 2,
    kAclAll   = kAclRead | kAclWrite | kAclAdmin,
};

struct AclUser {
    std::string username;
    bool enabled = true;
    bool nopass = true;
    std::vector<std::string> passwords;
    uint32_t perms = kAclAll;
};

class AclStore {
public:
    explicit AclStore(std::string_view default_requirepass = {}) {
        AclUser def;
        def.username = "default";
        def.enabled = true;
        def.perms = kAclAll;
        if (!default_requirepass.empty()) {
            def.nopass = false;
            def.passwords.emplace_back(default_requirepass);
        } else {
            def.nopass = true;
        }
        users_.emplace("default", std::move(def));
    }

    bool default_requires_auth() const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = users_.find("default");
        if (it == users_.end()) return true;
        return !it->second.nopass;
    }

    bool authenticate(std::string_view user, std::string_view pass, uint32_t& out_perms) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = users_.find(std::string(user));
        if (it == users_.end() || !it->second.enabled) return false;
        const AclUser& u = it->second;
        if (u.nopass) {
            out_perms = u.perms;
            return true;
        }
        bool matched = false;
        for (const auto& pw : u.passwords) {
            if (constant_time_eq(pw, pass)) matched = true;
        }
        if (matched) out_perms = u.perms;
        return matched;
    }

    bool get_perms(std::string_view user, uint32_t& out_perms) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = users_.find(std::string(user));
        if (it == users_.end() || !it->second.enabled) return false;
        out_perms = it->second.perms;
        return true;
    }

    // Apply Redis-style ACL SETUSER rules: on, off, nopass, resetpass, >pw, +@all, -@all, +@read, -@read, +@write, -@write, +@admin, -@admin
    bool set_user(std::string_view user, const std::vector<std::string_view>& rules, std::string& err) {
        if (user.empty()) { err = "ERR invalid username"; return false; }
        std::lock_guard<std::mutex> lk(mtx_);
        auto& u = users_[std::string(user)];
        if (u.username.empty()) {
            u.username = std::string(user);
            u.enabled = false;
            u.nopass = false;
            u.perms = 0;
        }
        for (auto r : rules) {
            if (r == "on") u.enabled = true;
            else if (r == "off") u.enabled = false;
            else if (r == "nopass") { u.nopass = true; u.passwords.clear(); }
            else if (r == "resetpass") { u.nopass = false; u.passwords.clear(); }
            else if (r.size() > 1 && r[0] == '>') {
                u.nopass = false;
                u.passwords.emplace_back(r.substr(1));
            }
            else if (r == "+@all" || r == "allcommands") u.perms = kAclAll;
            else if (r == "-@all" || r == "nocommands")  u.perms = 0;
            else if (r == "+@read")  u.perms |= kAclRead;
            else if (r == "-@read")  u.perms &= ~kAclRead;
            else if (r == "+@write") u.perms |= kAclWrite;
            else if (r == "-@write") u.perms &= ~kAclWrite;
            else if (r == "+@admin") u.perms |= kAclAdmin;
            else if (r == "-@admin") u.perms &= ~kAclAdmin;
            else if (r == "~*" || r == "allkeys") { /* all keyspace allowed */ }
            else {
                err = "ERR Error in ACL SETUSER modifier '" + std::string(r) + "'";
                return false;
            }
        }
        return true;
    }

    size_t del_users(const std::vector<std::string_view>& names, std::string& err) {
        std::lock_guard<std::mutex> lk(mtx_);
        for (auto n : names) {
            if (n == "default") {
                err = "ERR The 'default' user cannot be removed";
                return 0;
            }
        }
        size_t removed = 0;
        for (auto n : names) {
            removed += users_.erase(std::string(n));
        }
        return removed;
    }

    std::vector<std::string> list_users() const {
        std::lock_guard<std::mutex> lk(mtx_);
        std::vector<std::string> out;
        out.reserve(users_.size());
        for (const auto& [name, u] : users_) out.push_back(name);
        return out;
    }

    std::vector<std::string> describe_users() const {
        std::lock_guard<std::mutex> lk(mtx_);
        std::vector<std::string> out;
        out.reserve(users_.size());
        for (const auto& [name, u] : users_) {
            std::string line = "user " + name + (u.enabled ? " on" : " off");
            if (u.nopass) line += " nopass";
            else if (!u.passwords.empty()) line += " #***";
            if (u.perms == kAclAll) line += " +@all";
            else {
                if (u.perms & kAclRead)  line += " +@read";
                if (u.perms & kAclWrite) line += " +@write";
                if (u.perms & kAclAdmin) line += " +@admin";
            }
            out.push_back(std::move(line));
        }
        return out;
    }

private:
    mutable std::mutex mtx_;
    std::unordered_map<std::string, AclUser> users_;
};

} // namespace oxnb::kv
