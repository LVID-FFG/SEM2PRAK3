#include <iostream>
#include <fstream>
#include <vector>
#include <unordered_map>
#include <thread>
#include <chrono>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <regex>
#include <csignal>
#include <sys/inotify.h>
#include <arpa/inet.h>
#include <sys/poll.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <pwd.h>
#include <fcntl.h>
#include "json.hpp"

using json = nlohmann::json;
using namespace std::chrono_literals;
using namespace std;

//Глобальные переменные для работы с сигналами
atomic<bool> g_running{true};
atomic<bool> g_reload_config{false};

//PID файл для демона
const string PID_FILE = "/var/run/siem_agent.pid";
const string DEFAULT_CONFIG_PATH = "/etc/siem_agent/agent_config.json";
const string DEFAULT_BINARY_PATH = "/usr/local/bin/siem_agent";
const string SYSTEMD_SERVICE_PATH = "/etc/systemd/system/siem-agent.service";

void signalHandler(int signal) {
    if (signal == SIGINT || signal == SIGTERM) {
        cout << "[АГЕНТ] Получен сигнал остановки..." << endl;
        g_running = false;
    } else if (signal == SIGHUP) {
        cout << "[АГЕНТ] Получен сигнал перезагрузки конфигурации..." << endl;
        g_reload_config = true;
    }
}

struct FilterRule {
    string field;
    string value;
    string op;
};

struct FilterGroup {
    vector<FilterRule> rules;
    string group_logic;
    string action;

    FilterGroup() : group_logic("and"), action("allow") {}
};

//Структура события
struct LogEvent {
    string timestamp;
    string hostname;
    string source;
    string event_type;
    string severity;
    string user;
    string process;
    string command;
    string raw_log;
    
    bool isEmpty() const {
        return timestamp.empty() && source.empty();
    }
    
    static LogEvent createEmpty() {
        return LogEvent{};
    }
};

class RotatingLogger {
private:
    string log_dir;
    string log_file;
    size_t max_size;
    size_t max_files;
    mutex mtx;
    ofstream current_log;
    bool daemon_mode;
    
public:
    RotatingLogger(const string& dir = "/var/log/siem_agent/", 
                   const string& filename = "agent.log",
                   size_t max_size_mb = 10, 
                   size_t max_file_count = 5,
                   bool daemon = false)
        : log_dir(dir), log_file(filename), 
          max_size(max_size_mb * 1024 * 1024), 
          max_files(max_file_count),
          daemon_mode(daemon) {
        
        filesystem::create_directories(log_dir);
        openCurrentLog();
    }
    
    ~RotatingLogger() {
        if (current_log.is_open()) {
            current_log.close();
        }
    }
    
    void log(const string& level, const string& message) {
        lock_guard<mutex> lock(mtx);
        
        if (current_log.tellp() > static_cast<streampos>(max_size)) {
            rotateLogs();
        }
        
        auto now = chrono::system_clock::now();
        auto now_time_t = chrono::system_clock::to_time_t(now);
        char time_buf[100];
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&now_time_t));
        
        current_log << "[" << time_buf << "] "
                   << "[" << level << "] "
                   << message << endl;
        
        if (!daemon_mode) {
            cout << "[" << time_buf << "] [" << level << "] " << message << endl;
        }
    }
    
    void info(const string& message) { log("INFO", message); }
    void warn(const string& message) { log("WARN", message); }
    void error(const string& message) { log("ERROR", message); }
    void debug(const string& message) { log("DEBUG", message); }
    
private:
    void openCurrentLog() {
        string full_path = log_dir + log_file;
        current_log.open(full_path, ios::app);
        if (!current_log.is_open()) {
            cerr << "Не удалось открыть лог файл: " + full_path << endl;
        }
    }
    
    void rotateLogs() {
        if (current_log.is_open()) {
            current_log.close();
        }
        
        for (int i = max_files - 1; i >= 0; --i) {
            string old_name = log_dir + log_file;
            if (i > 0) old_name += "." + to_string(i);
            
            string new_name = log_dir + log_file + "." + to_string(i + 1);
            
            if (filesystem::exists(old_name)) {
                filesystem::rename(old_name, new_name);
            }
        }
        
        string oldest = log_dir + log_file + "." + to_string(max_files + 1);
        if (filesystem::exists(oldest)) {
            filesystem::remove(oldest);
        }
        
        openCurrentLog();
    }
};

// Глобальный логгер
RotatingLogger* g_logger = nullptr;

//МЕНЕДЖЕР ЛОКАЛЬНОГО ХРАНИЛИЩА
class LocalStorage {
private:
    string storage_dir;
    mutex mtx;
    atomic<size_t> max_files{1000};
    atomic<size_t> max_total_size{100 * 1024 * 1024};
    
public:
    LocalStorage(const string& base_dir = "./local_storage/") 
        : storage_dir(base_dir) {
        filesystem::create_directories(storage_dir);
        if (g_logger) g_logger->info("Хранилище инициализировано: " + storage_dir);
    }
    
    bool saveEvent(const LogEvent& event, const string& agent_id) {
        lock_guard<mutex> lock(this->mtx);
        
        try {
            auto now = chrono::system_clock::now();
            auto timestamp = chrono::duration_cast<chrono::milliseconds>(
                now.time_since_epoch()).count();
            
            static atomic<size_t> counter{0};
            string filename = this->storage_dir + "event_" + 
                                   to_string(timestamp) + "_" +
                                   to_string(counter.fetch_add(1)) + ".json";
            
            if (this->getFileCount() >= this->max_files) {
                if (g_logger) g_logger->warn("Превышен лимит файлов, удаляем старые");
                this->cleanupOldFiles(100);
            }
            
            if (this->getTotalSize() >= this->max_total_size) {
                if (g_logger) g_logger->warn("Превышен лимит размера, удаляем старые");
                this->cleanupBySize(this->max_total_size / 2);
            }
            
            ofstream file(filename);
            if (!file.is_open()) {
                if (g_logger) g_logger->error("Не удалось открыть файл: " + filename);
                return false;
            }
            
            json event_data = {
                {"agent_id", agent_id},
                {"timestamp", event.timestamp},
                {"hostname", event.hostname},
                {"source", event.source},
                {"event_type", event.event_type},
                {"severity", event.severity},
                {"user", event.user},
                {"process", event.process},
                {"command", event.command},
                {"raw_log", event.raw_log},
                {"saved_at", to_string(timestamp)}
            };
            
            file << event_data.dump(4);
            file.close();
            
            if (g_logger) g_logger->info("Событие сохранено локально: " + event.event_type + 
                                         " (" + event.source + ")");
            return true;
            
        } catch (const exception& e) {
            if (g_logger) g_logger->error("Ошибка сохранения события: " + string(e.what()));
            return false;
        }
    }
    
    vector<pair<string, json>> loadAllEvents() {
        lock_guard<mutex> lock(this->mtx);
        vector<pair<string, json>> events;
        
        try {
            for (const auto& entry : filesystem::directory_iterator(this->storage_dir)) {
                if (entry.path().extension() == ".json") {
                    ifstream file(entry.path());
                    if (file.is_open()) {
                        try {
                            json j;
                            file >> j;
                            events.emplace_back(entry.path().string(), j);
                        } catch (const json::exception& e) {
                            if (g_logger) g_logger->error("Ошибка чтения файла: " + 
                                                         entry.path().string());
                        }
                        file.close();
                    }
                }
            }
            
            sort(events.begin(), events.end(),
                [](const auto& a, const auto& b) {
                    return a.first < b.first;
                });
            
        } catch (const exception& e) {
            if (g_logger) g_logger->error("Ошибка загрузки событий: " + string(e.what()));
        }
        
        return events;
    }
    
    bool removeEventFile(const string& filename) {
        lock_guard<mutex> lock(this->mtx);
        
        try {
            if (filesystem::remove(filename)) {
                if (g_logger) g_logger->info("Файл удален: " + filename);
                return true;
            }
        } catch (const exception& e) {
            if (g_logger) g_logger->error("Ошибка удаления файла: " + string(e.what()));
        }
        return false;
    }
    
    size_t getFileCount() {
        try {
            size_t count = 0;
            for (const auto& entry : filesystem::directory_iterator(this->storage_dir)) {
                if (entry.path().extension() == ".json") {
                    count++;
                }
            }
            return count;
        } catch (...) {
            return 0;
        }
    }
    
    size_t getTotalSize() {
        try {
            size_t total = 0;
            for (const auto& entry : filesystem::directory_iterator(this->storage_dir)) {
                if (entry.path().extension() == ".json") {
                    total += filesystem::file_size(entry.path());
                }
            }
            return total;
        } catch (...) {
            return 0;
        }
    }
    
    void cleanupOldFiles(size_t keep_count = 100) {
        try {
            vector<filesystem::path> files;
            
            for (const auto& entry : filesystem::directory_iterator(this->storage_dir)) {
                if (entry.path().extension() == ".json") {
                    files.push_back(entry.path());
                }
            }
            
            sort(files.begin(), files.end(),
                [](const auto& a, const auto& b) {
                    return filesystem::last_write_time(a) < 
                           filesystem::last_write_time(b);
                });
            
            size_t to_delete = files.size() > keep_count ? files.size() - keep_count : 0;
            for (size_t i = 0; i < to_delete && i < files.size(); ++i) {
                filesystem::remove(files[i]);
                if (g_logger) g_logger->info("Удален старый файл: " + files[i].string());
            }
            
        } catch (const exception& e) {
            if (g_logger) g_logger->error("Ошибка очистки старых файлов: " + string(e.what()));
        }
    }
    
    void cleanupBySize(size_t target_size) {
        try {
            vector<pair<filesystem::path, filesystem::file_time_type>> files;
            
            for (const auto& entry : filesystem::directory_iterator(this->storage_dir)) {
                if (entry.path().extension() == ".json") {
                    files.emplace_back(entry.path(), 
                                      filesystem::last_write_time(entry.path()));
                }
            }
            
            sort(files.begin(), files.end(),
                [](const auto& a, const auto& b) {
                    return a.second < b.second;
                });
            
            size_t current_size = this->getTotalSize();
            for (const auto& [path, _] : files) {
                if (current_size <= target_size) {
                    break;
                }
                
                size_t file_size = filesystem::file_size(path);
                if (filesystem::remove(path)) {
                    current_size -= file_size;
                    if (g_logger) g_logger->info("Удален файл для освобождения места: " + path.string());
                }
            }
            
        } catch (const exception& e) {
            if (g_logger) g_logger->error("Ошибка очистки по размеру: " + string(e.what()));
        }
    }
    
    void printStats() {
        size_t count = this->getFileCount();
        size_t size = this->getTotalSize();
        
        if (g_logger) {
            g_logger->info("Статистика хранилища: " + to_string(count) + 
                          " файлов, " + to_string(size / 1024) + 
                          " КБ (" + to_string(size / (1024 * 1024)) + " МБ)");
        }
    }
};

//КОЛЬЦЕВОЙ БУФЕР
class RingBuffer {
private:
    deque<LogEvent> buffer;
    size_t max_size;
    mutable mutex mtx;
    condition_variable not_full_cv;
    condition_variable not_empty_cv;
    atomic<bool> enabled{true};
    LocalStorage* localStorage;  // Указатель на хранилище
    string agent_id;             // ID агента для сохранения
    
public:
    RingBuffer(size_t capacity = 1000, LocalStorage* storage = nullptr, 
               const string& agent = "") 
        : max_size(capacity), localStorage(storage), agent_id(agent) {}
    
    ~RingBuffer() {
        enabled = false;
        not_full_cv.notify_all();
        not_empty_cv.notify_all();
    }
    
    bool push(const LogEvent& event) {
        unique_lock<mutex> lock(mtx);
        
        if (!enabled) return false;
        
        if (buffer.size() >= max_size) {
            // БУФЕР ПЕРЕПОЛНЕН - сохраняем событие в LocalStorage
            lock.unlock();
            
            if (localStorage) {
                bool saved = localStorage->saveEvent(event, agent_id);
                if (saved && g_logger) {
                    g_logger->warn("Буфер переполнен, событие сохранено в LocalStorage: " + 
                                  event.event_type + " (" + event.source + ")");
                }
                return saved;
            }
            return false;
        }
        
        buffer.push_back(event);
        not_empty_cv.notify_one();
        
        return true;
    }
    
    bool pop(LogEvent& event, bool blocking = true) {
        unique_lock<mutex> lock(mtx);
        
        if (!enabled) return false;
        
        if (!blocking && buffer.empty()) {
            return false;
        }
        
        if (buffer.empty()) {
            not_empty_cv.wait(lock, [this]() { 
                return !buffer.empty() || !enabled; 
            });
            
            if (!enabled || buffer.empty()) {
                return false;
            }
        }
        
        event = buffer.front();
        buffer.pop_front();
        not_full_cv.notify_one();
        
        return true;
    }
    
    size_t size() const {
        scoped_lock lock(mtx);
        return buffer.size();
    }
    
    bool empty() const {
        scoped_lock lock(mtx);
        return buffer.empty();
    }
    
    size_t capacity() const {
        return max_size;
    }
};

//Менеджер состояния файлов
class FileState {
private:
    string state_file_path;
    unordered_map<string, long long> file_offsets;
    mutable mutex mtx;

public:
    FileState(const string& path) : state_file_path(path) {
        load();
    }

    long long getOffset(const string& file_path) {
        lock_guard<mutex> lock(mtx);
        auto it = file_offsets.find(file_path);
        return (it != file_offsets.end()) ? it->second : 0;
    }

    void setOffset(const string& file_path, long long offset) {
        lock_guard<mutex> lock(mtx);
        file_offsets[file_path] = offset;
        save();
    }

    void ensureOffsetAtEnd(const vector<string>& paths) {
        bool changed = false;
        for (const auto& path : paths) {
            if (file_offsets.find(path) == file_offsets.end()) {
                struct stat st;
                if (stat(path.c_str(), &st) == 0) {
                    file_offsets[path] = st.st_size;
                    changed = true;
                }
            }
        }
        if (changed) {
            save();
        }
    }

private:
    void load() {
        lock_guard<mutex> lock(mtx);
        if (!filesystem::exists(state_file_path)) {
            return;
        }
        
        ifstream file(state_file_path);
        if (file.is_open()) {
            json j;
            try {
                file >> j;
                if (j.is_object()) {
                    for (auto& [key, value] : j.items()) {
                        if (value.is_number_integer()) {
                            file_offsets[key] = value.get<long long>();
                        }
                    }
                }
            } catch (const json::exception& e) {
                file_offsets.clear();
                if (g_logger) g_logger->error("Ошибка загрузки состояния файлов: " + string(e.what()));
            }
        }
    }

    void save() {
        try {
            json j = file_offsets;
            ofstream file(state_file_path);
            if (!file.is_open()) {
                if (g_logger) g_logger->error("Не удалось открыть файл состояния: " + state_file_path);
                return;
            }

            file << j.dump(4);
            file.close();

        } catch (const exception& e) {
            if (g_logger) g_logger->error("Ошибка сохранения состояния файлов: " + string(e.what()));
        }
    }
};

//ПАРСЕРЫ ЛОГОВ

// Вспомогательная функция для преобразования строки в нижний регистр
string toLower(const string& str) {
    string result = str;
    transform(result.begin(), result.end(), result.begin(), ::tolower);
    return result;
}

// Вспомогательная функция для получения имени пользователя по UID
string getUserFromUid(const string& uid_str) {
    try {
        int uid = stoi(uid_str);
        if (uid == 0) {
            return "root";
        }
        
        struct passwd* pw = getpwuid(uid);
        if (pw && pw->pw_name) {
            return pw->pw_name;
        }
        
        return "user_" + to_string(uid);
    } catch (const exception& e) {
        return "unknown_uid_" + uid_str;
    }
}

//ПАРСЕР AUDITLOG
LogEvent parseAuditLog(const string& line) {
    LogEvent event;
    event.raw_log = line;
    event.source = "auditd";
    
    // Извлекаем основной тип события
    regex type_regex(R"(type=([^ ]+))");
    smatch match;
    string original_type = "UNKNOWN";
    
    if (regex_search(line, match, type_regex)) {
        original_type = match[1].str();
        event.event_type = original_type;
    }

    // Извлекаем пользователя (приоритет: auid > uid > euid)
    string user = "unknown";
    regex auid_regex(R"(auid=([0-9]+))");
    regex uid_regex(R"(uid=([0-9]+))");
    regex euid_regex(R"(euid=([0-9]+))");
    
    if (regex_search(line, match, auid_regex) && match.size() > 1) {
        user = getUserFromUid(match[1].str());
    } else if (regex_search(line, match, uid_regex) && match.size() > 1) {
        user = getUserFromUid(match[1].str());
    } else if (regex_search(line, match, euid_regex) && match.size() > 1) {
        user = getUserFromUid(match[1].str());
    }
    event.user = user;

    // Извлекаем процесс
    regex comm_regex(R"(comm=\"([^\"]+)\")");
    if (regex_search(line, match, comm_regex) && match.size() > 1) {
        event.process = match[1].str();
    } else {
        event.process = "unknown";
    }

    // Извлекаем команду/исполняемый файл
    regex exe_regex(R"(exe=\"([^\"]+)\")");
    if (regex_search(line, match, exe_regex) && match.size() > 1) {
        event.command = match[1].str();
    } else {
        event.command = event.process;
    }

    // Извлекаем временную метку
    regex time_regex(R"(audit\(([\d\.]+):)");
    if (regex_search(line, match, time_regex) && match.size() > 1) {
        try {
            double unix_time = stod(match[1].str());
            time_t time_t_obj = static_cast<time_t>(unix_time);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gmtime(&time_t_obj));
            event.timestamp = string(buffer);
        } catch (const exception& e) {
            // Если ошибка, используем текущее время
            auto now = chrono::system_clock::now();
            time_t now_c = chrono::system_clock::to_time_t(now);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gmtime(&now_c));
            event.timestamp = string(buffer);
        }
    } else {
        // Если не нашли время в логе, используем текущее
        auto now = chrono::system_clock::now();
        time_t now_c = chrono::system_clock::to_time_t(now);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-dT%H:%M:%SZ", gmtime(&now_c));
        event.timestamp = string(buffer);
    }

    // Получаем hostname
    char hostname_buf[256];
    if (gethostname(hostname_buf, sizeof(hostname_buf)) == 0) {
        event.hostname = hostname_buf;
    } else {
        event.hostname = "localhost";
    }

    //===== КЛАССИФИКАЦИЯ СОБЫТИЙ=====
    
    string lower_line = toLower(line);
    string event_type_lower = toLower(original_type);
    
    // Устанавливаем severity по умолчанию
    event.severity = "medium";
    
    // 1. СОБЫТИЯ АУТЕНТИФИКАЦИИ
    if (event_type_lower == "user_auth" || event_type_lower == "user_acct" || 
        event_type_lower == "cred_acq" || event_type_lower == "login") {
        
        if (lower_line.find("res=success") != string::npos || 
            lower_line.find("success=yes") != string::npos) {
            event.event_type = "login_success";
            event.severity = "low";
        } else if (lower_line.find("res=failed") != string::npos || 
                   lower_line.find("success=no") != string::npos) {
            event.event_type = "login_failure";
            event.severity = "high";
        } else {
            event.event_type = "authentication";
        }
    }
    // 2. СОБЫТИЯ ПРАВ ДОСТУПА (AppArmor/SELinux)
    else if (event_type_lower == "avc" || lower_line.find("apparmor") != string::npos || 
             lower_line.find("selinux") != string::npos) {
        if (lower_line.find("denied") != string::npos) {
            event.event_type = "access_denied";
            event.severity = "medium";
        } else {
            event.event_type = "security_policy";
            event.severity = "low";
        }
    }
    // 3. СИСТЕМНЫЕ ВЫЗОВЫ
    else if (event_type_lower == "syscall") {
        if (lower_line.find("success=no") != string::npos) {
            event.event_type = "syscall_denied";
            event.severity = "medium";
        } else {
            event.event_type = "syscall";
            event.severity = "low";
        }
    }
    // 4. ИСПОЛНЕНИЕ КОМАНД
    else if (event_type_lower == "execve" || event_type_lower == "cmd") {
        event.event_type = "command_execution";
        
        // Проверяем опасные команды
        string cmd_lower = toLower(event.command);
        if (cmd_lower.find("sudo") != string::npos || cmd_lower.find("su ") != string::npos) {
            event.event_type = "privilege_escalation";
            event.severity = "high";
        } else if (cmd_lower.find("passwd") != string::npos || 
                   cmd_lower.find("chpass") != string::npos) {
            event.event_type = "password_change";
            event.severity = "high";
        } else if (cmd_lower.find("rm ") != string::npos || 
                   cmd_lower.find("shred") != string::npos ||
                   cmd_lower.find("dd ") != string::npos) {
            event.event_type = "file_deletion";
            event.severity = "high";
        } else if (cmd_lower.find("ssh") != string::npos || 
                   cmd_lower.find("scp") != string::npos ||
                   cmd_lower.find("sftp") != string::npos) {
            event.event_type = "remote_access";
            event.severity = "medium";
        } else if (cmd_lower.find("wget") != string::npos || 
                   cmd_lower.find("curl") != string::npos) {
            event.event_type = "network_download";
            event.severity = "medium";
        }
    }
    // 5. СЕТЕВЫЕ СОБЫТИЯ
    else if (event_type_lower.find("net") != string::npos || 
             event_type_lower == "socket" || event_type_lower == "connect") {
        event.event_type = "network_activity";
        event.severity = "medium";
    }
    // 6. ИЗМЕНЕНИЯ ПРАВ ДОСТУПА
    else if (event_type_lower.find("chgrp") != string::npos || 
             event_type_lower.find("chown") != string::npos ||
             event_type_lower.find("chmod") != string::npos) {
        event.event_type = "permission_change";
        event.severity = "high";
    }
    // 7. СОБЫТИЯ ФАЙЛОВОЙ СИСТЕМЫ
    else if (event_type_lower.find("path") != string::npos || 
             event_type_lower.find("file") != string::npos) {
        event.event_type = "file_access";
        event.severity = "low";
    }
    // 8. СОБЫТИЯ ПРОЦЕССОВ
    else if (event_type_lower.find("proctitle") != string::npos || 
             event_type_lower.find("cwd") != string::npos) {
        event.event_type = "process_activity";
        event.severity = "low";
    }
    // 9. КОНФИГУРАЦИОННЫЕ ИЗМЕНЕНИЯ
    else if (event_type_lower.find("config") != string::npos || 
             lower_line.find("changed") != string::npos) {
        event.event_type = "configuration_change";
        event.severity = "medium";
    }
    
    // Определяем severity по содержимому, если еще не определили
    if (event.severity == "medium") {
        if (lower_line.find("failed") != string::npos ||
            lower_line.find("error") != string::npos ||
            lower_line.find("denied") != string::npos) {
            event.severity = "high";
        } else if (lower_line.find("warning") != string::npos) {
            event.severity = "medium";
        } else if (lower_line.find("success") != string::npos ||
                   lower_line.find("allowed") != string::npos) {
            event.severity = "low";
        }
    }
    
    return event;
}

//ПАРСЕР SYSLOG
LogEvent parseSyslog(const string& line) {
    LogEvent event;
    event.raw_log = line;
    event.source = "syslog";
    event.severity = "low"; // По умолчанию
    
    // Стандартный формат syslog: Mmm dd hh:mm:ss hostname process[pid]: message
    regex syslog_regex(R"(^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)\[(\d+)\]:\s+(.*)$)");
    smatch match;
    
    if (regex_search(line, match, syslog_regex) && match.size() >= 6) {
        // Парсим timestamp
        string log_time = match[1].str();
        event.hostname = match[2].str();
        event.process = match[3].str();
        string pid = match[4].str();
        string message = match[5].str();
        
        // Формируем timestamp (текущий год + время из лога)
        auto now = chrono::system_clock::now();
        time_t now_c = chrono::system_clock::to_time_t(now);
        tm* now_tm = gmtime(&now_c);
        int current_year = now_tm->tm_year + 1900;
        
        // Пытаемся спарсить время из лога
        tm log_tm = {};
        istringstream ss(log_time + " " + to_string(current_year));
        ss >> get_time(&log_tm, "%b %d %H:%M:%S %Y");
        
        if (!ss.fail()) {
            time_t log_time_t = mktime(&log_tm);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gmtime(&log_time_t));
            event.timestamp = string(buffer);
        } else {
            // Если не удалось распарсить, используем текущее время
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", now_tm);
            event.timestamp = string(buffer);
        }
        
        event.command = message;
        
        // Классификация событий syslog
        string lower_msg = toLower(message);
        
        // АУТЕНТИФИКАЦИЯ
        if (lower_msg.find("authentication failure") != string::npos ||
            lower_msg.find("failed password") != string::npos ||
            lower_msg.find("incorrect password") != string::npos ||
            lower_msg.find("invalid password") != string::npos) {
            event.event_type = "login_failure";
            event.severity = "high";
            
            // Извлекаем имя пользователя
            regex user_regex(R"(user[=:]?\s*(\S+))", regex::icase);
            if (regex_search(message, match, user_regex) && match.size() > 1) {
                event.user = match[1].str();
            } else if (lower_msg.find("root") != string::npos) {
                event.user = "root";
            } else {
                event.user = "unknown";
            }
        }
        else if (lower_msg.find("accepted password") != string::npos ||
                 lower_msg.find("session opened") != string::npos ||
                 lower_msg.find("authentication success") != string::npos) {
            event.event_type = "login_success";
            event.severity = "low";
            
            // Извлекаем имя пользователя
            regex user_regex(R"(for\s+(\S+)\s+from)");
            if (regex_search(message, match, user_regex) && match.size() > 1) {
                event.user = match[1].str();
            } else {
                event.user = "unknown";
            }
        }
        // SUDO КОМАНДЫ
        else if (lower_msg.find("sudo:") != string::npos) {
            event.event_type = "sudo_command";
            event.severity = "high";
            
            // Извлекаем пользователя и команду
            regex sudo_regex(R"(sudo:\s+(\S+)\s+:\s+TTY=.*COMMAND=(.*))");
            if (regex_search(message, match, sudo_regex) && match.size() > 2) {
                event.user = match[1].str();
                event.command = match[2].str();
            } else {
                event.user = "unknown";
            }
        }
        // СЕТЕВЫЕ СОБЫТИЯ
        else if (lower_msg.find("connection") != string::npos ||
                 lower_msg.find("connected") != string::npos ||
                 lower_msg.find("disconnected") != string::npos) {
            event.event_type = "network_connection";
            event.severity = "medium";
        }
        // ДИСКОВЫЕ ОШИБКИ
        else if (lower_msg.find("disk") != string::npos &&
                 (lower_msg.find("full") != string::npos ||
                  lower_msg.find("error") != string::npos)) {
            event.event_type = "disk_error";
            event.severity = "high";
        }
        // ПАМЯТЬ
        else if (lower_msg.find("memory") != string::npos &&
                 lower_msg.find("error") != string::npos) {
            event.event_type = "memory_error";
            event.severity = "high";
        }
        // СЕРВИСЫ И ДЕМОНЫ
        else if (lower_msg.find("started") != string::npos ||
                 lower_msg.find("stopped") != string::npos ||
                 lower_msg.find("restarted") != string::npos) {
            event.event_type = "service_change";
            event.severity = "medium";
            
            // Определяем сервис
            regex service_regex(R"((\S+)\s+(?:started|stopped|restarted))");
            if (regex_search(message, match, service_regex) && match.size() > 1) {
                event.process = match[1].str();
            }
        }
        // КЕРНЕЛЬНЫЕ СООБЩЕНИЯ
        else if (event.process == "kernel" || lower_msg.find("kernel:") != string::npos) {
            event.event_type = "kernel_message";
            event.severity = "medium";
            
            if (lower_msg.find("error") != string::npos ||
                lower_msg.find("panic") != string::npos ||
                lower_msg.find("oops") != string::npos) {
                event.severity = "high";
            }
        }
        // CRON ЗАДАНИЯ
        else if (event.process == "CRON" || lower_msg.find("cron") != string::npos) {
            event.event_type = "cron_job";
            event.severity = "low";
            
            // Извлекаем пользователя для cron
            regex cron_regex(R"(\((\S+)\)\s+CMD)");
            if (regex_search(message, match, cron_regex) && match.size() > 1) {
                event.user = match[1].str();
            }
        }
        // ДЕФОЛТНЫЙ ТИП
        else {
            event.event_type = "system_message";
            event.user = "system";
            
            // Определяем severity по ключевым словам
            if (lower_msg.find("error") != string::npos ||
                lower_msg.find("critical") != string::npos ||
                lower_msg.find("fatal") != string::npos) {
                event.severity = "high";
            } else if (lower_msg.find("warning") != string::npos ||
                       lower_msg.find("alert") != string::npos) {
                event.severity = "medium";
            } else {
                event.severity = "low";
            }
        }
    } else {
        // Если строка не соответствует формату syslog
        event.event_type = "system_message";
        event.hostname = "localhost";
        event.process = "unknown";
        event.user = "system";
        event.command = line;
        event.severity = "low";
        
        // Используем текущее время
        auto now = chrono::system_clock::now();
        time_t now_c = chrono::system_clock::to_time_t(now);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gmtime(&now_c));
        event.timestamp = string(buffer);
        
        // Получаем реальный hostname
        char hostname_buf[256];
        if (gethostname(hostname_buf, sizeof(hostname_buf)) == 0) {
            event.hostname = hostname_buf;
        }
    }
    
    return event;
}

//ПАРСЕР BASH HISTORY
LogEvent parseBashHistory(const string& line, const string& user) {
    LogEvent event;
    event.raw_log = line;
    event.source = "bash_history";
    event.user = user;
    event.process = "bash";
    event.severity = "low";
    
    // Удаляем лишние пробелы
    string trimmed_line;
    istringstream iss(line);
    string token;
    while (iss >> token) {
        if (!trimmed_line.empty()) trimmed_line += " ";
        trimmed_line += token;
    }
    
    event.command = trimmed_line;
    
    // Классификация команд bash
    string lower_cmd = toLower(trimmed_line);
    
    // ПРИВИЛЕГИРОВАННЫЕ КОМАНДЫ
    if (lower_cmd.find("sudo ") != string::npos || 
        lower_cmd.find("su ") != string::npos ||
        lower_cmd.find("doas ") != string::npos) {
        event.event_type = "privilege_escalation";
        event.severity = "high";
    }
    // УПРАВЛЕНИЕ ПАРОЛЯМИ
    else if (lower_cmd.find("passwd") != string::npos ||
             lower_cmd.find("chpasswd") != string::npos ||
             lower_cmd.find("usermod") != string::npos) {
        event.event_type = "user_management";
        event.severity = "high";
    }
    // УДАЛЕНИЕ ФАЙЛОВ
    else if (lower_cmd.find("rm ") != string::npos ||
             lower_cmd.find("shred ") != string::npos ||
             lower_cmd.find("unlink ") != string::npos) {
        event.event_type = "file_deletion";
        event.severity = "high";
        
        // Особо опасные команды удаления
        if (lower_cmd.find("rm -rf") != string::npos ||
            lower_cmd.find("rm -fr") != string::npos ||
            lower_cmd.find("rm -r ") != string::npos) {
            event.severity = "critical";
        }
    }
    // СЕТЕВЫЕ КОМАНДЫ
    else if (lower_cmd.find("ssh ") != string::npos ||
             lower_cmd.find("scp ") != string::npos ||
             lower_cmd.find("sftp ") != string::npos) {
        event.event_type = "remote_access";
        event.severity = "medium";
    }
    // ЗАГРУЗКА ФАЙЛОВ
    else if (lower_cmd.find("wget ") != string::npos ||
             lower_cmd.find("curl ") != string::npos) {
        event.event_type = "network_download";
        event.severity = "medium";
        
        // Опасные загрузки
        if (lower_cmd.find("-O") != string::npos ||
            lower_cmd.find("> ") != string::npos) {
            event.severity = "high";
        }
    }
    // ПРОСМОТР СИСТЕМНОЙ ИНФОРМАЦИИ
    else if (lower_cmd.find("ps ") != string::npos ||
             lower_cmd.find("top") != string::npos ||
             lower_cmd.find("htop") != string::npos) {
        event.event_type = "process_inspection";
        event.severity = "low";
    }
    // ПРОСМОТР СЕТЕВОЙ ИНФОРМАЦИИ
    else if (lower_cmd.find("netstat") != string::npos ||
             lower_cmd.find("ss ") != string::npos ||
             lower_cmd.find("ifconfig") != string::npos) {
        event.event_type = "network_inspection";
        event.severity = "low";
    }
    // РАБОТА С ФАЙЛАМИ
    else if (lower_cmd.find("cat ") != string::npos ||
             lower_cmd.find("less ") != string::npos ||
             lower_cmd.find("more ") != string::npos) {
        event.event_type = "file_viewing";
        event.severity = "low";
        
        // Чтение системных файлов
        if (lower_cmd.find("/etc/") != string::npos ||
            lower_cmd.find("/var/log/") != string::npos) {
            event.severity = "medium";
        }
    }
    // РЕДАКТИРОВАНИЕ ФАЙЛОВ
    else if (lower_cmd.find("vim ") != string::npos ||
             lower_cmd.find("nano ") != string::npos ||
             lower_cmd.find("vi ") != string::npos) {
        event.event_type = "file_editing";
        event.severity = "low";
        
        // Редактирование системных файлов
        if (lower_cmd.find("/etc/") != string::npos) {
            event.severity = "high";
        }
    }
    // СКРИПТЫ И ПРОГРАММИРОВАНИЕ
    else if (lower_cmd.find("python") != string::npos ||
             lower_cmd.find("perl ") != string::npos ||
             lower_cmd.find("bash ") != string::npos) {
        event.event_type = "script_execution";
        event.severity = "medium";
    }
    // КОМПИЛЯЦИЯ
    else if (lower_cmd.find("gcc ") != string::npos ||
             lower_cmd.find("g++ ") != string::npos ||
             lower_cmd.find("make ") != string::npos) {
        event.event_type = "compilation";
        event.severity = "low";
    }
    // АРХИВАЦИЯ
    else if (lower_cmd.find("tar ") != string::npos ||
             lower_cmd.find("zip ") != string::npos ||
             lower_cmd.find("gzip ") != string::npos) {
        event.event_type = "archiving";
        event.severity = "low";
    }
    // ДЕФОЛТНЫЙ ТИП
    else {
        event.event_type = "shell_command";
    }
    
    // Используем текущее время (в истории bash нет временных меток в строке)
    auto now = chrono::system_clock::now();
    time_t now_c = chrono::system_clock::to_time_t(now);
    char buffer[100];
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", localtime(&now_c));
    event.timestamp = string(buffer);
    
    // Получаем hostname
    char hostname_buf[256];
    if (gethostname(hostname_buf, sizeof(hostname_buf)) == 0) {
        event.hostname = hostname_buf;
    } else {
        event.hostname = "localhost";
    }
    
    return event;
}

//Функция проверки фильтра
bool matchesFilter(const LogEvent& event, const FilterRule& rule) {
    string event_value;
    
    // Определяем какое поле проверяем
    if (rule.field == "event_type") {
        event_value = event.event_type;
    } else if (rule.field == "severity") {
        event_value = event.severity;
    } else if (rule.field == "user") {
        event_value = event.user;
    } else if (rule.field == "source") {
        event_value = event.source;
    } else if (rule.field == "process") {
        event_value = event.process;
    } else if (rule.field == "command") {
        event_value = event.command;
    } else if (rule.field == "raw_log") {
        event_value = event.raw_log;
    } else if (rule.field == "hostname") {
        event_value = event.hostname;
    } else {
        // Неизвестное поле
        if (g_logger) {
            g_logger->warn("Неизвестное поле фильтра: " + rule.field);
        }
        return false;
    }

    // Обработка операторов
    if (rule.op == "=" || rule.op == "==") {
        return event_value == rule.value;
        
    } else if (rule.op == "!=") {
        return event_value != rule.value;
        
    } else if (rule.op == "contains") {
        string event_lower = event_value;
        string rule_lower = rule.value;
        transform(event_lower.begin(), event_lower.end(), event_lower.begin(), ::tolower);
        transform(rule_lower.begin(), rule_lower.end(), rule_lower.begin(), ::tolower);
        return event_lower.find(rule_lower) != string::npos;
        
    } else if (rule.op == "starts_with") {
        if (rule.value.size() > event_value.size()) return false;
        return event_value.rfind(rule.value, 0) == 0;
        
    } else if (rule.op == "ends_with") {
        if (rule.value.size() > event_value.size()) return false;
        return equal(rule.value.rbegin(), rule.value.rend(), event_value.rbegin());
        
    } else if (rule.op == "in") {
        // спискок значений через запятую
        stringstream ss(rule.value);
        string item;
        
        while (getline(ss, item, ',')) {
            // Убираем пробелы
            size_t start = item.find_first_not_of(" \t");
            size_t end = item.find_last_not_of(" \t");
            if (start != string::npos && end != string::npos) {
                item = item.substr(start, end - start + 1);
            }
            
            if (event_value == item) {
                return true;
            }
        }
        return false;
    }
    
    return false;
}

bool applyFilterGroup(const LogEvent& event, const FilterGroup& group) {
    if (group.rules.empty()) {
        return true;
    }
    
    bool matches = false;
    
    if (group.group_logic == "or") {
        matches = false;
        for (const auto& rule : group.rules) {
            if (matchesFilter(event, rule)) {
                matches = true;
                break;
            }
        }
    } else {
        matches = true;
        for (const auto& rule : group.rules) {
            if (!matchesFilter(event, rule)) {
                matches = false;
                break;
            }
        }
    }
    
    return matches;
}

//Клиент для отправки данных
class DBClient {
private:
    string host;
    int port;
    int socket_fd;
    bool connected;
    mutable mutex mtx;
    atomic<bool> server_available{true};
    atomic<int> consecutive_failures{0};
    const int max_consecutive_failures = 3;
    LocalStorage& localStorage;
    
    bool isConnectionAlive() {
        if (socket_fd < 0 || !connected) {
            return false;
        }
        
        struct pollfd pfd;
        pfd.fd = socket_fd;
        pfd.events = POLLOUT | POLLERR | POLLHUP;
        pfd.revents = 0;
        
        int result = poll(&pfd, 1, 0);
        
        if (result < 0) {
            return false;
        } else if (result == 0) {
            return true;
        } else {
            if (pfd.revents & POLLERR || pfd.revents & POLLHUP || pfd.revents & POLLNVAL) {
                return false;
            }
            return true;
        }
    }
    
    bool safeSend(const string& message) {
        if (!connected || socket_fd < 0) {
            return false;
        }
        
        ssize_t total_sent = 0;
        const char* data = message.c_str();
        size_t remaining = message.length();
        
        while (remaining > 0) {
            ssize_t sent = ::send(socket_fd, data + total_sent, remaining, MSG_NOSIGNAL);
            
            if (sent < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    this_thread::sleep_for(chrono::milliseconds(10));
                    continue;
                } else if (errno == EPIPE || errno == ECONNRESET || errno == ENOTCONN) {
                    return false;
                } else {
                    return false;
                }
            } else if (sent == 0) {
                return false;
            }
            
            total_sent += sent;
            remaining -= sent;
        }
        
        return true;
    }

public:
    DBClient(const string& h, int p, LocalStorage& ls) 
        : host(h), port(p), socket_fd(-1), connected(false), localStorage(ls) {}

    bool connect() {
        lock_guard<mutex> lock(mtx);
        if (connected && isConnectionAlive()) {
            return true;
        }
        
        if (socket_fd >= 0) {
            close(socket_fd);
            socket_fd = -1;
            connected = false;
        }

        socket_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (socket_fd < 0) {
            if (g_logger) g_logger->error("Ошибка создания сокета: " + string(strerror(errno)));
            server_available = false;
            return false;
        }

        struct sockaddr_in server_addr;
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);
        
        if (inet_pton(AF_INET, host.c_str(), &server_addr.sin_addr) <= 0) {
            if (g_logger) g_logger->error("Неверный IP-адрес: " + host);
            close(socket_fd);
            socket_fd = -1;
            server_available = false;
            return false;
        }

        int connect_result = ::connect(socket_fd, (struct sockaddr*)&server_addr, sizeof(server_addr));
        
        if (connect_result < 0) {
            if (g_logger) g_logger->warn("Сервер недоступен: " + host + ":" + to_string(port) + " - " + strerror(errno));
            close(socket_fd);
            socket_fd = -1;
            server_available = false;
            consecutive_failures++;
            return false;
        }
        
        struct timeval timeout;
        timeout.tv_sec = 5;
        timeout.tv_usec = 0;
        setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        connected = true;
        server_available = true;
        consecutive_failures = 0;
        if (g_logger) g_logger->info("Подключен к " + host + ":" + to_string(port));
        return true;
    }

    bool sendBatch(const vector<LogEvent>& events, const string& agent_id) {
        if (events.empty()) {
            return true;
        }

        if (!connected || !isConnectionAlive()) {
            if (!connect()) {
                if (g_logger) g_logger->warn("Сервер недоступен! Сохраняем " + to_string(events.size()) + " событий локально");
                
                bool all_saved = true;
                for (size_t i = 0; i < events.size(); ++i) {
                    const auto& event = events[i];
                    if (!localStorage.saveEvent(event, agent_id)) {
                        all_saved = false;
                        if (g_logger) g_logger->error("Ошибка сохранения события " + to_string(i+1) + ": " + event.event_type);
                    }
                }
                
                if (all_saved && events.size() > 0) {
                    if (g_logger) g_logger->info("Все " + to_string(events.size()) + " событий успешно сохранены локально");
                }
                return all_saved;
            }
        }

        json events_array = json::array();
        for (const auto& event : events) {
            json event_json = {
                {"timestamp", event.timestamp},
                {"hostname", event.hostname},
                {"source", event.source},
                {"event_type", event.event_type},
                {"severity", event.severity},
                {"user", event.user},
                {"process", event.process},
                {"command", event.command},
                {"raw_log", event.raw_log}
            };
            events_array.push_back(event_json);
        }

        auto now = chrono::system_clock::now();
        auto now_ms = chrono::time_point_cast<chrono::milliseconds>(now);
        auto epoch = now_ms.time_since_epoch();
        auto value = chrono::duration_cast<chrono::milliseconds>(epoch);
        
        json batch_json = {
            {"agent_id", agent_id},
            {"timestamp", to_string(value.count())},
            {"events", events_array}
        };

        string message = batch_json.dump() + "\n";

        if (!safeSend(message)) {
            lock_guard<mutex> lock(mtx);
            connected = false;
            consecutive_failures++;
            
            if (consecutive_failures >= max_consecutive_failures) {
                server_available = false;
                if (g_logger) g_logger->warn("Сервер считается недоступным");
            }
            
            if (socket_fd >= 0) {
                close(socket_fd);
                socket_fd = -1;
            }
            
            if (g_logger) g_logger->info("Сохраняем " + to_string(events.size()) + " событий локально из-за ошибки отправки");
            bool all_saved = true;
            for (const auto& event : events) {
                if (!localStorage.saveEvent(event, agent_id)) {
                    all_saved = false;
                }
            }
            return all_saved;
        }
        
        if (g_logger) g_logger->info("Отправлено " + to_string(events.size()) + " событий");
        consecutive_failures = 0;
        return true;
    }
    
    bool retryFailedEvents(const string& agent_id) {
        if (!connected && !connect()) {
            if (g_logger) g_logger->warn("Не удалось подключиться для повторной отправки");
            return false;
        }
        
        auto saved_events = localStorage.loadAllEvents();
        if (saved_events.empty()) {
            return true;
        }
        
        if (g_logger) g_logger->info("Пытаемся отправить " + to_string(saved_events.size()) + " сохраненных событий");
        
        vector<string> successfully_sent;
        
        for (auto& [filename, event_data] : saved_events) {
            try {
                LogEvent event;
                event.timestamp = event_data.value("timestamp", "");
                event.hostname = event_data.value("hostname", "");
                event.source = event_data.value("source", "");
                event.event_type = event_data.value("event_type", "");
                event.severity = event_data.value("severity", "");
                event.user = event_data.value("user", "");
                event.process = event_data.value("process", "");
                event.command = event_data.value("command", "");
                event.raw_log = event_data.value("raw_log", "");
                
                vector<LogEvent> single_event = {event};
                if (sendBatch(single_event, agent_id)) {
                    successfully_sent.push_back(filename);
                } else {
                    if (g_logger) g_logger->warn("Прекращаем повторную отправку из-за ошибки");
                    break;
                }
            } catch (const exception& e) {
                if (g_logger) g_logger->error("Ошибка обработки сохраненного события: " + string(e.what()));
            }
        }
        
        for (const auto& filename : successfully_sent) {
            localStorage.removeEventFile(filename);
        }
        
        if (g_logger) {
            g_logger->info("Успешно отправлено " + to_string(successfully_sent.size()) + 
                          " из " + to_string(saved_events.size()) + " сохраненных событий");
        }
        
        return !successfully_sent.empty();
    }
    
    bool isServerAvailable() const {
        return server_available.load();
    }
    
    bool checkConnection() {
        if (connected) {
            char test_byte = 0;
            ssize_t result = ::send(socket_fd, &test_byte, 0, MSG_NOSIGNAL);
            if (result < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                connected = false;
                server_available = false;
                if (g_logger) g_logger->warn("Соединение разорвано");
                return false;
            }
            return true;
        }
        return connect();
    }

    void disconnect() {
        lock_guard<mutex> lock(mtx);
        if (connected && socket_fd >= 0) {
            close(socket_fd);
            socket_fd = -1;
            connected = false;
        }
    }

    ~DBClient() {
        disconnect();
    }
};

//Класс для мониторинга bash history
class BashHistoryMonitor {
private:
    string username;
    string history_file;
    FileState& file_state;
    RingBuffer& ring_buffer;
    LocalStorage& localStorage;
    atomic<bool> should_stop;
    thread monitor_thread;
    vector<FilterGroup> filters;
    string agent_id;
    
public:
    BashHistoryMonitor(const string& user, FileState& fs, RingBuffer& rb, 
                       LocalStorage& ls, const vector<FilterGroup>& filter_groups,
                       const string& agent)
        : username(user), file_state(fs), ring_buffer(rb), localStorage(ls), 
          should_stop(false), agent_id(agent) {
        
        struct passwd* pw = getpwnam(user.c_str());
        if (pw) {
            history_file = string(pw->pw_dir) + "/.bash_history";
            if (g_logger) g_logger->info("Найден пользователь " + user + ", история: " + history_file);
        } else {
            vector<string> possible_paths = {"/home/" + user + "/.bash_history", "/root/.bash_history"};
            
            for (const auto& path : possible_paths) {
                if (filesystem::exists(path)) {
                    history_file = path;
                    if (g_logger) g_logger->info("Найден файл истории: " + history_file);
                    break;
                }
            }
            
            if (history_file.empty()) {
                if (g_logger) g_logger->warn("Не удалось найти bash_history для пользователя: " + user);
                return;
            }
        }
        
        if (!filesystem::exists(history_file)) {
            if (g_logger) g_logger->warn("Файл истории не найден: " + history_file);
            return;
        }
        
        if (access(history_file.c_str(), R_OK) != 0) {
            if (g_logger) g_logger->warn("Нет прав на чтение файла истории: " + history_file);
            return;
        }
        
        filters = filter_groups;
        
        monitor_thread = thread(&BashHistoryMonitor::monitorLoop, this);
    }
    
    ~BashHistoryMonitor() {
        stop();
    }
    
    void stop() {
        should_stop = true;
        if (monitor_thread.joinable()) {
            monitor_thread.join();
        }
    }
    
private:
    void monitorLoop() {
        if (!filesystem::exists(history_file)) {
            if (g_logger) g_logger->warn("Файл истории не найден: " + history_file);
            return;
        }
        
        file_state.ensureOffsetAtEnd({history_file});
        
        while (!should_stop.load() && g_running) {
            try {
                processHistoryFile();
                this_thread::sleep_for(5s);
            } catch (const exception& e) {
                if (g_logger) g_logger->error("Ошибка в мониторе истории: " + string(e.what()));
                this_thread::sleep_for(10s);
            }
        }
    }
    
    void processHistoryFile() {
        ifstream file(history_file, ios::binary);
        if (!file.is_open()) {
            if (g_logger) g_logger->error("Не удалось открыть файл истории: " + history_file);
            return;
        }
        
        file.seekg(0, ios::end);
        auto current_size = file.tellg();
        file.seekg(0, ios::beg);
        
        auto offset = file_state.getOffset(history_file);
        
        if (current_size < offset) {
            if (g_logger) g_logger->info("Обнаружена ротация файла истории " + history_file);
            offset = 0;
        }
        
        file.seekg(offset, ios::beg);
        
        string line;
        int lines_read = 0;
        int lines_filtered = 0;
        
        while (getline(file, line)) {
            if (line.empty() || line[0] == '#') {
                continue;
            }
            
            LogEvent parsed_event = parseBashHistory(line, username);
            
            // Применяем фильтрацию
            bool should_keep = true;
            for (const auto& filter_group : filters) {
                if (!applyFilterGroup(parsed_event, filter_group)) {
                    should_keep = false;
                    lines_filtered++;
                    break;
                }
            }
            
            if (should_keep) {
                // Пытаемся добавить в буфер, при переполнении сохраняем в LocalStorage
                if (!ring_buffer.push(parsed_event)) {
                    // Буфер переполнен, сохраняем в LocalStorage
                    localStorage.saveEvent(parsed_event, agent_id);
                }
            }
            
            lines_read++;
            offset = file.tellg();
        }
        
        if (lines_read - lines_filtered > 0) {
            if (lines_filtered > 0 && g_logger) {
                g_logger->info("История: прочитано " + to_string(lines_read) + 
                              " строк, отфильтровано " + to_string(lines_filtered) + 
                              ", добавлено " + to_string(lines_read - lines_filtered));
            }
            file_state.setOffset(history_file, offset);
        }
        
        file.close();
    }
};

//Модуль сбора логов
class LogCollector {
private:
    vector<string> log_paths;
    vector<string> log_types;
    vector<string> bash_users;
    FileState& file_state;
    RingBuffer& ring_buffer;
    LocalStorage& localStorage;
    atomic<bool> should_stop;
    thread monitor_thread;
    DBClient& client;
    vector<FilterGroup> filters;
    string agent_id;
    
    vector<unique_ptr<BashHistoryMonitor>> bash_monitors;

    int inotify_fd;
    int stop_event_fd;
    unordered_map<int, string> wd_to_path;

public:
    LogCollector(const vector<string>& paths, 
                 const vector<string>& types,
                 const vector<string>& users,
                 FileState& fs, 
                 RingBuffer& rb, 
                 LocalStorage& ls,
                 DBClient& c,
                 const vector<FilterGroup>& filter_groups,
                 const string& agent)
        : log_paths(paths), log_types(types), bash_users(users), 
          file_state(fs), ring_buffer(rb), localStorage(ls),
          should_stop(false), client(c), agent_id(agent),
          inotify_fd(-1), stop_event_fd(-1) {
        
        filters = filter_groups;
        
        // Создаем мониторы bash истории для пользователей
        for (const auto& user : bash_users) {
            try {
                bash_monitors.push_back(
                    make_unique<BashHistoryMonitor>(user, file_state, ring_buffer, 
                                                   localStorage, filters, agent_id)
                );
                if (g_logger) g_logger->info("Мониторинг bash history для пользователя: " + user);
            } catch (const exception& e) {
                if (g_logger) g_logger->error("Ошибка создания монитора истории для " + user + ": " + string(e.what()));
            }
        }
        
        // Инициализируем inotify для мониторинга файлов логов
        inotify_fd = inotify_init1(IN_NONBLOCK);
        if (inotify_fd < 0) {
            if (g_logger) g_logger->error("Ошибка инициализации inotify: " + string(strerror(errno)));
            return;
        }

        stop_event_fd = eventfd(0, EFD_CLOEXEC);
        if (stop_event_fd < 0) {
            if (g_logger) g_logger->error("Ошибка инициализации eventfd: " + string(strerror(errno)));
            close(inotify_fd);
            inotify_fd = -1;
            return;
        }

        // Добавляем наблюдение за файлами логов
        for (size_t i = 0; i < log_paths.size(); ++i) {
            if (access(log_paths[i].c_str(), F_OK) != 0) {
                if (g_logger) g_logger->error("Файл не существует: " + log_paths[i]);
                continue;
            }
            
            if (access(log_paths[i].c_str(), R_OK) != 0) {
                if (g_logger) g_logger->error("Нет прав на чтение файла: " + log_paths[i]);
                continue;
            }
            
            int wd = inotify_add_watch(inotify_fd, log_paths[i].c_str(), 
                                       IN_MODIFY | IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE_SELF);
            if (wd < 0) {
                if (g_logger) g_logger->error("Ошибка добавления наблюдения за " + 
                                             log_paths[i] + ": " + string(strerror(errno)));
            } else {
                wd_to_path[wd] = log_paths[i];
                if (g_logger) g_logger->info("Начато наблюдение за " + log_paths[i]);
            }
        }

        // Устанавливаем позиции чтения в конец файлов
        file_state.ensureOffsetAtEnd(log_paths);

        // Запускаем поток мониторинга
        monitor_thread = thread(&LogCollector::monitorLoop, this);
    }

    void stop() {
        should_stop = true;
        
        // Останавливаем мониторы bash истории
        for (auto& monitor : bash_monitors) {
            monitor->stop();
        }
        bash_monitors.clear();
        
        // Останавливаем поток мониторинга
        if (inotify_fd >= 0) {
            close(inotify_fd);
            inotify_fd = -1;
        }
        if (stop_event_fd >= 0) {
            uint64_t val = 1;
            write(stop_event_fd, &val, sizeof(val));
        }
        
        if (monitor_thread.joinable()) {
            monitor_thread.join();
        }
        
        if (stop_event_fd >= 0) {
            close(stop_event_fd);
            stop_event_fd = -1;
        }
    }

private:
    void monitorLoop() {
        if (inotify_fd < 0 || stop_event_fd < 0) {
            return;
        }
        
        char buffer[4096];
        struct pollfd fds[2];
        fds[0].fd = inotify_fd;
        fds[0].events = POLLIN;
        fds[1].fd = stop_event_fd;
        fds[1].events = POLLIN;

        while (!should_stop.load() && g_running) {
            int ret = poll(fds, 2, 100);

            if (ret < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EBADF) {
                    break;
                }
                break;
            } else if (ret == 0) {
                continue;
            }
            
            if (fds[0].revents & POLLIN) {
                int length = read(inotify_fd, buffer, sizeof(buffer));
                if (length < 0) {
                    if (errno == EBADF) {
                        break;
                    }
                    if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        break;
                    }
                } else if (length > 0) {
                    int i = 0;
                    while (i < length) {
                        struct inotify_event* event = (struct inotify_event*)&buffer[i];
                        if (event->wd >= 0 && wd_to_path.count(event->wd)) {
                            string path = wd_to_path[event->wd];
                            processFile(path);
                        }
                        i += sizeof(struct inotify_event) + event->len;
                    }
                }
            }
            
            if (fds[1].revents & POLLIN) {
                uint64_t val;
                read(stop_event_fd, &val, sizeof(val));
                break;
            }
        }
    }

    void processFile(const string& path) {
        string log_type = "unknown";
        for (size_t i = 0; i < log_paths.size(); ++i) {
            if (log_paths[i] == path) {
                log_type = log_types[i];
                break;
            }
        }

        ifstream file(path, ios::binary);
        if (!file.is_open()) {
            return;
        }

        file.seekg(0, ios::end);
        auto current_size = file.tellg();
        file.seekg(0, ios::beg);

        auto offset = file_state.getOffset(path);

        if (current_size < offset) {
            if (g_logger) g_logger->info("Обнаружена ротация файла " + path);
            offset = 0;
        }

        file.seekg(offset, ios::beg);

        string line;
        int lines_read = 0;
        int lines_filtered = 0;
        
        while (getline(file, line)) {
            LogEvent parsed_event;

            if (log_type == "auditd") {
                parsed_event = parseAuditLog(line);
            } else if (log_type == "syslog" || log_type == "auth") {
                parsed_event = parseSyslog(line);
            } else {
                parsed_event = parseSyslog(line);
                parsed_event.source = log_type;
            }

            // Применяем фильтрацию
            bool should_keep = true;
            for (const auto& filter_group : filters) {
                if (!applyFilterGroup(parsed_event, filter_group)) {
                    should_keep = false;
                    lines_filtered++;
                    break;
                }
            }

            if (should_keep) {
                // Пытаемся добавить в буфер, при переполнении сохраняем в LocalStorage
                if (!ring_buffer.push(parsed_event)) {
                    // Буфер переполнен, сохраняем в LocalStorage
                    localStorage.saveEvent(parsed_event, agent_id);
                }
            }

            lines_read++;
            offset = file.tellg();
        }

        if (lines_read - lines_filtered > 0) {
            if (lines_filtered > 0 && g_logger) {
                g_logger->info("Прочитано " + to_string(lines_read) + " строк, отфильтровано " 
                              + to_string(lines_filtered) + ", добавлено " 
                              + to_string(lines_read - lines_filtered));
            }
            file_state.setOffset(path, offset);
        }

        file.close();
    }
};

//Конфигурация
struct AgentConfig {
    string server_host = "127.0.0.1";
    int server_port = 5140;
    string agent_id = "agent-ubuntu-01";
    vector<string> log_paths;
    vector<string> log_types;
    vector<string> bash_users;
    vector<FilterGroup> filter_groups;
    size_t buffer_size = 1000;
    int send_interval = 5;
    size_t batch_size = 10;
    int retry_interval = 60;
    int connection_check_interval = 10;
    bool daemon_mode = false;
    string log_dir = "/var/log/siem_agent/";
    string storage_dir = "/var/lib/siem_agent/storage/";
    string state_file = "/var/lib/siem_agent/state.json";
    size_t log_max_size_mb = 10;
    size_t log_max_files = 5;
};

bool validateConfig(const AgentConfig& config) {
    vector<string> errors;
    
    if (config.server_host.empty()) {
        errors.push_back("server_host не может быть пустым");
    }
    if (config.server_port < 1 || config.server_port > 65535) {
        errors.push_back("server_port должен быть в диапазоне 1-65535");
    }
    
    if (config.agent_id.empty()) {
        errors.push_back("agent_id не может быть пустым");
    }
    
    if (config.log_paths.size() != config.log_types.size()) {
        errors.push_back("Количество log_paths и log_types не совпадает");
    }
    
    for (size_t i = 0; i < config.log_paths.size(); ++i) {
        if (config.log_paths[i].empty()) {
            errors.push_back("log_paths[" + to_string(i) + "] пустой");
        }
        if (config.log_types[i].empty()) {
            errors.push_back("log_types[" + to_string(i) + "] пустой");
        }
    }
    
    if (config.send_interval <= 0) {
        errors.push_back("send_interval должен быть > 0");
    }
    if (config.batch_size <= 0) {
        errors.push_back("batch_size должен быть > 0");
    }
    if (config.retry_interval <= 0) {
        errors.push_back("retry_interval должен быть > 0");
    }
    if (config.connection_check_interval <= 0) {
        errors.push_back("connection_check_interval должен быть > 0");
    }
    
    if (config.buffer_size <= 0) {
        errors.push_back("buffer_size должен быть > 0");
    }
    
    if (config.log_max_size_mb <= 0) {
        errors.push_back("log_max_size_mb должен быть > 0");
    }
    if (config.log_max_files <= 0) {
        errors.push_back("log_max_files должен быть > 0");
    }
    
    if (!errors.empty()) {
        cerr << "[КОНФИГ] Ошибки валидации конфигурации:" << endl;
        for (const auto& error : errors) {
            cerr << "  - " << error << endl;
        }
        return false;
    }
    
    return true;
}

AgentConfig loadConfig(const string& path) {
    AgentConfig config;
    
    if (!filesystem::exists(path)) {
        cerr << "[КОНФИГ] Файл конфигурации не найден: " << path << endl;
        return config;
    }
    
    if (access(path.c_str(), R_OK) != 0) {
        cerr << "[КОНФИГ] Нет прав на чтение файла: " << path << endl;
        return config;
    }
    
    ifstream file(path);
    if (!file.is_open()) {
        cerr << "[КОНФИГ] Не удалось открыть файл конфигурации " << path << endl;
        return config;
    }

    json j;
    try {
        file >> j;
        if (!config.daemon_mode) {
            cout << "[КОНФИГ] Загружена конфигурация из: " << path << endl;
        }
    } catch (const json::exception& e) {
        cerr << "[КОНФИГ] Ошибка парсинга JSON в файле " << path << ": " << e.what() << endl;
        return config;
    }

    if (j.contains("server") && j["server"].is_object()) {
        if (j["server"].contains("host") && j["server"]["host"].is_string()) {
            config.server_host = j["server"]["host"].get<string>();
        }
        if (j["server"].contains("port") && j["server"]["port"].is_number_integer()) {
            config.server_port = j["server"]["port"].get<int>();
        }
    }

    if (j.contains("agent") && j["agent"].is_object()) {
        if (j["agent"].contains("id") && j["agent"]["id"].is_string()) {
            config.agent_id = j["agent"]["id"].get<string>();
        }
    }

    if (j.contains("sources") && j["sources"].is_array()) {
        for (const auto& src : j["sources"]) {
            if (src.contains("path") && src["path"].is_string() &&
                src.contains("type") && src["type"].is_string()) {
                config.log_paths.push_back(src["path"].get<string>());
                config.log_types.push_back(src["type"].get<string>());
            }
        }
    }

    if (j.contains("storage") && j["storage"].is_object()) {
        if (j["storage"].contains("storage_dir") && j["storage"]["storage_dir"].is_string()) {
            config.storage_dir = j["storage"]["storage_dir"].get<string>();
        }
        if (j["storage"].contains("state_file") && j["storage"]["state_file"].is_string()) {
            config.state_file = j["storage"]["state_file"].get<string>();
        }
    }
    
    if (j.contains("bash_users") && j["bash_users"].is_array()) {
        for (const auto& user : j["bash_users"]) {
            if (user.is_string()) {
                config.bash_users.push_back(user.get<string>());
            }
        }
    }

    if (j.contains("filter_groups") && j["filter_groups"].is_array()) {
        for (const auto& group_json : j["filter_groups"]) {
            FilterGroup group;
            
            if (group_json.contains("group_logic") && group_json["group_logic"].is_string()) {
                group.group_logic = group_json["group_logic"].get<string>();
            }
            
            if (group_json.contains("action") && group_json["action"].is_string()) {
                group.action = group_json["action"].get<string>();
            }
            
            if (group_json.contains("rules") && group_json["rules"].is_array()) {
                for (const auto& rule_json : group_json["rules"]) {
                    FilterRule rule;
                    
                    if (rule_json.contains("field") && rule_json["field"].is_string()) {
                        rule.field = rule_json["field"].get<string>();
                    }
                    
                    if (rule_json.contains("operator") && rule_json["operator"].is_string()) {
                        rule.op = rule_json["operator"].get<string>();
                    }
                    
                    if (rule_json.contains("value") && rule_json["value"].is_string()) {
                        rule.value = rule_json["value"].get<string>();
                    }
                    
                    group.rules.push_back(rule);
                }
            }
            
            config.filter_groups.push_back(group);
        }
    }

    if (j.contains("buffer") && j["buffer"].is_object()) {
        if (j["buffer"].contains("size") && j["buffer"]["size"].is_number_integer()) {
            config.buffer_size = j["buffer"]["size"].get<size_t>();
        }
    }

    if (j.contains("send_interval") && j["send_interval"].is_number_integer()) {
        config.send_interval = j["send_interval"].get<int>();
    }

    if (j.contains("batch_size") && j["batch_size"].is_number_integer()) {
        config.batch_size = j["batch_size"].get<size_t>();
    }

    if (j.contains("retry_interval") && j["retry_interval"].is_number_integer()) {
        config.retry_interval = j["retry_interval"].get<int>();
    }

    if (j.contains("connection_check_interval") && j["connection_check_interval"].is_number_integer()) {
        config.connection_check_interval = j["connection_check_interval"].get<int>();
    }

    if (j.contains("daemon_mode") && j["daemon_mode"].is_boolean()) {
        config.daemon_mode = j["daemon_mode"].get<bool>();
    }

    if (j.contains("logging") && j["logging"].is_object()) {
        if (j["logging"].contains("log_dir") && j["logging"]["log_dir"].is_string()) {
            config.log_dir = j["logging"]["log_dir"].get<string>();
        }
        if (j["logging"].contains("max_size_mb") && j["logging"]["max_size_mb"].is_number_integer()) {
            config.log_max_size_mb = j["logging"]["max_size_mb"].get<size_t>();
        }
        if (j["logging"].contains("max_files") && j["logging"]["max_files"].is_number_integer()) {
            config.log_max_files = j["logging"]["max_files"].get<size_t>();
        }
    }

    file.close();
    return config;
}

//Функции для работы в режиме демона
bool createPidFile(pid_t pid = getpid()) {
    ofstream pid_file(PID_FILE);
    if (!pid_file.is_open()) {
        cerr << "Не удалось создать PID файл: " << PID_FILE << endl;
        return false;
    }
    pid_file << pid << endl;
    pid_file.close();
    
    chmod(PID_FILE.c_str(), 0644);
    return true;
}

void removePidFile() {
    filesystem::remove(PID_FILE);
}

bool isAlreadyRunning() {
    ifstream pid_file(PID_FILE);
    if (!pid_file.is_open()) {
        return false;
    }
    
    pid_t old_pid;
    pid_file >> old_pid;
    pid_file.close();
    
    if (kill(old_pid, 0) == 0) {
        char proc_path[1024];
        char exe_path[1024];
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", old_pid);
        
        ssize_t len = readlink(proc_path, exe_path, sizeof(exe_path)-1);
        if (len != -1) {
            exe_path[len] = '\0';
            if (strstr(exe_path, "siem_agent") != nullptr) {
                return true;
            }
        }
    }
    
    removePidFile();
    return false;
}

//Функции проверки сервиса
bool checkServiceInstalled() {
    struct stat buffer;
    return (stat(SYSTEMD_SERVICE_PATH.c_str(), &buffer) == 0);
}

bool checkServiceRunning() {
    int result = system("systemctl is-active --quiet siem-agent 2>/dev/null");
    return (WEXITSTATUS(result) == 0);
}

//ФУНКЦИИ ПРОВЕРКИ СТАТУСА
void showSystemdStatus(char* argv[]) {
    cout << "\n=== СТАТУС SIEM Agent (Systemd сервис) ===" << endl;
    
    if (!checkServiceInstalled()) {
        cout << "Сервис не установлен." << endl;
        cout << "   Используйте: " << argv[0] << " --install" << endl;
        return;
    }
    
    cout << "Проверка systemd сервиса:" << endl;
    int result = system("systemctl status siem-agent --no-pager");
    cout << "Дополнительная информация:" << endl;
    
    if (checkServiceRunning()) {
        cout << "Сервис работает (active)" << endl;
        
        // Показать логи журнала
        cout << "\nПоследние 10 строк из journalctl:" << endl;
        system("journalctl -u siem-agent -n 10 --no-pager");
    } else {
        cout << "Сервис не работает (inactive)" << endl;
        
        // Проверить причину
        cout << "Проверка причины:" << endl;
        system("systemctl status siem-agent --no-pager | tail -20");
    }
    
    cout << endl;
}

void showDaemonStatus(char* argv[]) {
    cout << "\n=== СТАТУС SIEM Agent (Демон/процесс) ===" << endl;
    
    ifstream pid_file(PID_FILE);
    if (pid_file.is_open()) {
        pid_t pid;
        pid_file >> pid;
        pid_file.close();
        
        if (kill(pid, 0) == 0) {
            cout << "Демон запущен с PID: " << pid << endl;
            
            // Получить информацию о процессе
            string proc_status = "/proc/" + to_string(pid) + "/status";
            ifstream status_file(proc_status);
            if (status_file.is_open()) {
                string line;
                cout << "Информация о процессе:" << endl;
                for (int i = 0; i < 5 && getline(status_file, line); i++) {
                    cout << "   " << line << endl;
                }
                status_file.close();
            }
            
            // Проверить использование памяти
            string proc_statm = "/proc/" + to_string(pid) + "/statm";
            ifstream statm_file(proc_statm);
            if (statm_file.is_open()) {
                string statm;
                getline(statm_file, statm);
                stringstream ss(statm);
                long size, resident, share, text, lib, data, dt;
                ss >> size >> resident >> share >> text >> lib >> data >> dt;
                
                long page_size = sysconf(_SC_PAGESIZE) / 1024; // в КБ
                long mem_usage_kb = resident * page_size;
                long mem_usage_mb = mem_usage_kb / 1024;
                
                cout << "   Использование памяти: " << mem_usage_mb << " MB (" 
                     << mem_usage_kb << " KB)" << endl;
                statm_file.close();
            }
            
            // Проверить файлы логов
            cout << "\nПроверка логов и хранилища:" << endl;
            
            // Загрузить конфиг для проверки путей
            AgentConfig config = loadConfig(DEFAULT_CONFIG_PATH);
            if (config.agent_id == "agent-ubuntu-01" && config.log_paths.empty()) {
                // Попробуем найти конфиг в других местах
                vector<string> possible_paths = {
                    "agent_config.json",
                    "./agent_config.json",
                    "../agent_config.json",
                    "/etc/siem_agent/agent_config.json"
                };
                
                for (const auto& path : possible_paths) {
                    if (filesystem::exists(path) && access(path.c_str(), R_OK) == 0) {
                        config = loadConfig(path);
                        if (!config.log_paths.empty()) {
                            break;
                        }
                    }
                }
            }
            
            // Проверить лог файл
            string log_file = config.log_dir + "/agent.log";
            if (filesystem::exists(log_file)) {
                auto log_size = filesystem::file_size(log_file);
                cout << "   Лог файл: " << log_file << " (" 
                     << log_size / 1024 << " KB)" << endl;
                
                // Показать последние строки лога
                cout << "   Последние строки лога:" << endl;
                string cmd = "tail -5 " + log_file + " 2>/dev/null";
                FILE* pipe = popen(cmd.c_str(), "r");
                if (pipe) {
                    char buffer[256];
                    while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
                        cout << "   " << buffer;
                    }
                    pclose(pipe);
                }
            } else {
                cout << "   Лог файл не найден: " << log_file << endl;
            }
            
            // Проверить хранилище
            if (filesystem::exists(config.storage_dir)) {
                size_t file_count = 0;
                size_t total_size = 0;
                for (const auto& entry : filesystem::directory_iterator(config.storage_dir)) {
                    if (entry.path().extension() == ".json") {
                        file_count++;
                        total_size += filesystem::file_size(entry.path());
                    }
                }
                cout << "   Локальное хранилище: " << file_count << " файлов, " 
                     << total_size / 1024 << " KB" << endl;
            }
            
            // Проверить файл состояния
            if (filesystem::exists(config.state_file)) {
                auto state_size = filesystem::file_size(config.state_file);
                cout << "   Файл состояния: " << config.state_file << " (" 
                     << state_size << " bytes)" << endl;
            }
            
        } else {
            cout << "PID файл существует, но процесс " << pid << " не запущен" << endl;
            cout << "   Возможно, демон был убит некорректно." << endl;
            cout << "   Удаляю старый PID файл..." << endl;
            removePidFile();
        }
    } else {
        cout << "Демон не запущен (PID файл не найден)" << endl;
        cout << "   Используйте: " << argv[0] << " --daemon" << endl;
    }
    
    // Проверить, запущен ли процесс другим способом
    cout << "Поиск процессов SIEM Agent:" << endl;
    system("ps aux | grep -E 'siem_agent|siem-agent' | grep -v grep | grep -v status");
    
    cout << endl;
}

//Функция для создания systemd сервиса
void createSystemdService() {
    cout << endl;
    cout << "Установка SIEM Agent как службы" << endl;
    cout << endl;
    
    if (geteuid() != 0) {
        cout << "Ошибка: требуется запуск с правами root (sudo)" << endl;
        return;
    }
    
    if (checkServiceInstalled()) {
        cout << "Сервис уже установлен. Хотите переустановить? (y/N): ";
        string answer;
        getline(cin, answer);
        
        if (answer != "y" && answer != "Y") {
            cout << "Установка отменена." << endl;
            return;
        }
        
        if (checkServiceRunning()) {
            system("systemctl stop siem-agent >/dev/null 2>&1");
            cout << "Сервис остановлен." << endl;
        }
        
        filesystem::remove(SYSTEMD_SERVICE_PATH);
        cout << "Старый сервис удален. Переустанавливаем..." << endl;
    }
    
    cout << "[1/6] Копирование исполняемого файла..." << endl;
    
    string current_binary;
    char exe_path[1024];
    ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path)-1);
    if (len != -1) {
        exe_path[len] = '\0';
        current_binary = exe_path;
    } else {
        current_binary = "./siem_agent";
    }
    
    ifstream src_binary(current_binary, ios::binary);
    if (!src_binary.is_open()) {
        cout << "Ошибка: не удалось открыть текущий исполняемый файл" << endl;
        return;
    }
    
    ofstream dst_binary(DEFAULT_BINARY_PATH, ios::binary);
    if (!dst_binary.is_open()) {
        cout << "Ошибка: не удалось открыть целевой файл " + DEFAULT_BINARY_PATH << endl;
        src_binary.close();
        return;
    }
    
    dst_binary << src_binary.rdbuf();
    dst_binary.close();
    src_binary.close();
    
    chmod(DEFAULT_BINARY_PATH.c_str(), 0755);
    cout << "Исполняемый файл скопирован в " << DEFAULT_BINARY_PATH << endl;
    
    cout << "[2/6] Создание системных директорий..." << endl;
    
    vector<string> dirs_to_create = {
        "/etc/siem_agent",
        "/var/log/siem_agent",
        "/var/lib/siem_agent",
        "/var/lib/siem_agent/storage",
        "/var/run"
    };
    
    for (const auto& dir : dirs_to_create) {
        if (filesystem::create_directories(dir)) {
            cout << "Создана директория: " << dir << endl;
        } else if (filesystem::exists(dir)) {
            cout << "Директория существует: " << dir << endl;
        } else {
            cout << "Ошибка создания директории: " << dir << endl;
        }
    }
    
    cout << "[3/6] Настройка конфигурации..." << endl;
    
    string default_config_content = R"({
    "server": {
        "host": "127.0.0.1",
        "port": 5140
    },
    "agent": {
        "id": "agent-ubuntu-01"
    },
    "sources": [
        {
            "path": "/var/log/audit/audit.log",
            "type": "auditd"
        },
        {
            "path": "/var/log/syslog",
            "type": "syslog"
        },
        {
            "path": "/var/log/auth.log",
            "type": "auth"
        }
    ],
    "bash_users": ["root"],
    "filter_groups": [
        {
            "group_logic": "or",
            "rules": [
                {
                    "field": "severity",
                    "operator": "==",
                    "value": "high"
                },
                {
                    "field": "event_type",
                    "operator": "==",
                    "value": "login_failure"
                }
            ]
        }
    ],
    "storage": {
        "storage_dir": "/var/lib/siem_agent/storage/",
        "state_file": "/var/lib/siem_agent/state.json"
    },
    "buffer": {
        "size": 1000
    },
    "send_interval": 5,
    "batch_size": 10,
    "retry_interval": 60,
    "connection_check_interval": 10,
    "daemon_mode": true,
    "logging": {
        "log_dir": "/var/log/siem_agent/",
        "max_size_mb": 10,
        "max_files": 5
    }
})";
    
    bool config_copied = false;
    vector<string> possible_configs = {
        "agent_config.json",
        "./agent_config.json",
        "/etc/siem_agent/agent_config.json",
        "../agent_config.json"
    };
    
    for (const auto& config_path : possible_configs) {
        ifstream src_config(config_path, ios::binary);
        if (src_config.is_open()) {
            ofstream dst_config(DEFAULT_CONFIG_PATH, ios::binary);
            if (dst_config.is_open()) {
                dst_config << src_config.rdbuf();
                dst_config.close();
                config_copied = true;
                cout << "Конфигурация скопирована из " + config_path << endl;
                break;
            }
            src_config.close();
        }
    }
    
    if (!config_copied) {
        ofstream dst_config(DEFAULT_CONFIG_PATH);
        if (dst_config.is_open()) {
            dst_config << default_config_content;
            dst_config.close();
            cout << "Создан конфигурационный файл по умолчанию" << endl;
        } else {
            cout << "Ошибка создания конфигурационного файла" << endl;
        }
    }
    
    chmod(DEFAULT_CONFIG_PATH.c_str(), 0640);
    
    cout << "[4/6] Создание systemd сервиса..." << endl;
    
    ofstream service_file(SYSTEMD_SERVICE_PATH);
    if (!service_file.is_open()) {
        cout << "Ошибка создания файла сервиса: " + SYSTEMD_SERVICE_PATH << endl;
        return;
    }
    
    service_file << "[Unit]\n";
    service_file << "Description=SIEM Agent for security log collection\n";
    service_file << "After=network.target\n";
    service_file << "After=network-online.target\n";
    service_file << "Wants=network-online.target\n\n";
    
    service_file << "[Service]\n";
    service_file << "Type=simple\n";
    service_file << "PIDFile=" << PID_FILE << "\n";
    service_file << "ExecStart=" << DEFAULT_BINARY_PATH << " --daemon\n";
    service_file << "ExecStop=/bin/kill -TERM $MAINPID\n";
    service_file << "ExecReload=/bin/kill -HUP $MAINPID\n";
    service_file << "Restart=always\n";
    service_file << "RestartSec=10\n";
    service_file << "User=root\n";
    service_file << "Group=root\n";
    service_file << "WorkingDirectory=/var/lib/siem_agent\n";
    service_file << "StandardOutput=syslog\n";
    service_file << "StandardError=syslog\n";
    service_file << "SyslogIdentifier=siem-agent\n\n";
    
    service_file << "[Install]\n";
    service_file << "WantedBy=multi-user.target\n";
    
    service_file.close();
    
    chmod(SYSTEMD_SERVICE_PATH.c_str(), 0644);
    cout << "Файл сервиса создан: " << SYSTEMD_SERVICE_PATH << endl;
    
    cout << "[5/6] Перезагрузка systemd..." << endl;
    
    int result = system("systemctl daemon-reload >/dev/null 2>&1");
    if (result == 0) {
        cout << "systemd успешно перезагружен" << endl;
    } else {
        cout << "Ошибка перезагрузки systemd" << endl;
    }
    
    cout << "[6/6] Настройка автозапуска..." << endl;
    
    result = system("systemctl enable siem-agent >/dev/null 2>&1");
    if (result == 0) {
        cout << "Сервис включен для автозапуска" << endl;
    } else {
        cout << "Ошибка включения сервиса" << endl;
    }
    
    cout << endl;
    cout << "          Установка завершена!" << endl;
    cout << endl;
    cout << "\nКоманды для управления:" << endl;
    cout << "  sudo systemctl start siem-agent     # Запустить сервис" << endl;
    cout << "  sudo systemctl stop siem-agent      # Остановить сервис" << endl;
    cout << "  sudo systemctl status siem-agent    # Показать статус" << endl;
    cout << "  sudo systemctl restart siem-agent   # Перезапустить" << endl;
    cout << "  sudo systemctl reload siem-agent    # Перезагрузить конфиг" << endl;
    cout << "\nЛоги доступны в:" << endl;
    cout << "  /var/log/siem_agent/agent.log" << endl;
    cout << "  journalctl -u siem-agent -f" << endl;
    cout << "\nКонфигурация:" << endl;
    cout << "  /etc/siem_agent/agent_config.json" << endl;
    cout << "========================================\n" << endl;
}

//Функция сброса состояния агента
void resetAgent(const string& config_path) {
    cout << "\n=== СБРОС СОСТОЯНИЯ SIEM AGENT ===" << endl;
    
    ifstream pid_file(PID_FILE);
    if (pid_file.is_open()) {
        pid_t pid;
        pid_file >> pid;
        pid_file.close();
        
        if (kill(pid, 0) == 0) {
            cout << "Останавливаем агент с PID " << pid << "..." << endl;
            kill(pid, SIGTERM);
            
            for (int i = 0; i < 5; i++) {
                if (kill(pid, 0) != 0) break;
                this_thread::sleep_for(chrono::seconds(1));
            }
            
            if (kill(pid, 0) == 0) {
                cout << "Агент не завершился, отправляем SIGKILL..." << endl;
                kill(pid, SIGKILL);
            }
        }
        removePidFile();
    }
    
    // Пробуем найти конфигурационный файл
    string actual_config_path = config_path;
    if (!filesystem::exists(config_path) || access(config_path.c_str(), R_OK) != 0) {
        vector<string> possible_paths = {
            "agent_config.json",
            "./agent_config.json",
            "../agent_config.json",
            "/etc/siem_agent/agent_config.json",
            DEFAULT_CONFIG_PATH
        };
        
        for (const auto& path : possible_paths) {
            if (filesystem::exists(path) && access(path.c_str(), R_OK) == 0) {
                actual_config_path = path;
                cout << "Найден конфигурационный файл: " << actual_config_path << endl;
                break;
            }
        }
    }
    
    AgentConfig config = loadConfig(actual_config_path);
    
    cout << "\n[1/5] Очистка логов агента..." << endl;
    try {
        filesystem::remove_all(config.log_dir);
        filesystem::create_directories(config.log_dir);
        cout << "Логи очищены: " << config.log_dir << endl;
    } catch (const exception& e) {
        cout << "Ошибка очистки логов: " << e.what() << endl;
    }
    
    cout << "[2/5] Очистка локального хранилища..." << endl;
    try {
        filesystem::remove_all(config.storage_dir);
        filesystem::create_directories(config.storage_dir);
        cout << "Хранилище очищено: " << config.storage_dir << endl;
    } catch (const exception& e) {
        cout << "Ошибка очистки хранилища: " << e.what() << endl;
    }
    
    cout << "[3/5] Очистка состояния файлов..." << endl;
    try {
        filesystem::remove(config.state_file);
        cout << "Состояние файлов очищено: " << config.state_file << endl;
    } catch (const exception& e) {
        cout << "Ошибка очистки состояния файлов: " << e.what() << endl;
    }
    
    cout << "[4/5] Удаление PID файла..." << endl;
    removePidFile();
    
    cout << "[5/5] Остановка systemd сервиса..." << endl;
    system("systemctl stop siem-agent >/dev/null 2>&1");
    system("systemctl disable siem-agent >/dev/null 2>&1");
    
    cout << "\n=== СБРОС ЗАВЕРШЕН ===" << endl;
}

int main(int argc, char* argv[]) {
    bool install_service = false;
    bool stop_daemon = false;
    bool systemd_status = false;
    bool daemon_status = false;
    bool reload_config = false;
    bool run_as_daemon = false;
    bool reset_agent = false;
    string config_path = "agent_config.json";
    
    for (int i = 1; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--install") {
            install_service = true;
        } else if (arg == "--stop") {
            stop_daemon = true;
        } else if (arg == "--sstatus") {
            systemd_status = true;
        } else if (arg == "--dstatus") {
            daemon_status = true;
        } else if (arg == "--reload") {
            reload_config = true;
        } else if (arg == "--daemon") {
            run_as_daemon = true;
        } else if (arg == "--reset") {
            reset_agent = true;
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            cout << "Использование: " << argv[0] << " [опции]" << endl;
            cout << "Опции:" << endl;
            cout << "  --install          Создать systemd сервис для автозапуска" << endl;
            cout << "  --stop             Остановить работающий демон" << endl;
            cout << "  --sstatus          Проверить статус systemd сервиса" << endl;
            cout << "  --dstatus          Проверить статус демона/процесса" << endl;
            cout << "  --reload           Перезагрузить конфигурацию" << endl;
            cout << "  --daemon           Запустить в режиме демона" << endl;
            cout << "  --reset            Полный сброс состояния агента (логи, хранилище)" << endl;
            cout << "  --config <path>    Указать путь к конфигурационному файлу" << endl;
            cout << "  --help, -h         Показать эту справку" << endl;
            return 0;
        }
    }
    
    if (install_service) {
        createSystemdService();
        
        cout << "\nЗапускаем сервис..." << endl;
        system("systemctl start siem-agent >/dev/null 2>&1");
        
        this_thread::sleep_for(chrono::seconds(1));
        cout << "\nТекущий статус:" << endl;
        system("systemctl status siem-agent --no-pager");
        
        return 0;
    }
    
    if (reset_agent) {
        resetAgent(config_path);
        return 0;
    }
    
    if (stop_daemon) {
        cout << "Остановка SIEM Agent..." << endl;
        
        if (checkServiceInstalled() && checkServiceRunning()) {
            cout << "Останавливаем через systemd..." << endl;
            system("systemctl stop siem-agent >/dev/null 2>&1");
        }
        
        ifstream pid_file(PID_FILE);
        if (pid_file.is_open()) {
            pid_t pid;
            pid_file >> pid;
            pid_file.close();
            
            if (kill(pid, 0) == 0) {
                cout << "Отправляем SIGTERM процессу " << pid << "..." << endl;
                if (kill(pid, SIGTERM) == 0) {
                    cout << "Сигнал остановки отправлен" << endl;
                    
                    for (int i = 0; i < 10; i++) {
                        if (kill(pid, 0) != 0) {
                            break;
                        }
                        this_thread::sleep_for(chrono::seconds(1));
                    }
                    
                    if (kill(pid, 0) == 0) {
                        cout << "Процесс не завершился, отправляем SIGKILL..." << endl;
                        kill(pid, SIGKILL);
                    }
                } else {
                    cout << "Не удалось остановить процесс " << pid << endl;
                }
            }
            removePidFile();
        } else {
            cout << "Агент не запущен" << endl;
        }
        
        cout << "SIEM Agent остановлен" << endl;
        return 0;
    }
    
    if (systemd_status) {
        showSystemdStatus(argv);
        return 0;
    }
    
    if (daemon_status) {
        showDaemonStatus(argv);
        return 0;
    }
    
    if (reload_config) {
        ifstream pid_file(PID_FILE);
        if (!pid_file.is_open()) {
            cout << "Агент не запущен" << endl;
            return 1;
        }
        
        pid_t pid;
        pid_file >> pid;
        pid_file.close();
        
        if (kill(pid, SIGHUP) == 0) {
            cout << "Сигнал перезагрузки конфигурации отправлен процессу " << pid << endl;
        } else {
            cout << "Не удалось отправить сигнал процессу " << pid << endl;
        }
        return 0;
    }
    
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);
    signal(SIGHUP, signalHandler);
    
    AgentConfig config;
    
    // Функция для поиска конфигурационного файла
    auto findConfigFile = [&]() -> string {
        vector<string> possible_paths = {
            config_path,  // Путь из аргументов командной строки
            "agent_config.json",
            "./agent_config.json",
            "../agent_config.json",
            "/etc/siem_agent/agent_config.json",
            "/usr/local/etc/siem_agent/agent_config.json",
            DEFAULT_CONFIG_PATH
        };
        
        // Если запущен в режиме демона, добавляем путь относительно бинарного файла
        if (run_as_daemon) {
            char exe_path[1024];
            ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path)-1);
            if (len != -1) {
                exe_path[len] = '\0';
                string exe_dir = filesystem::path(exe_path).parent_path().string();
                possible_paths.push_back(exe_dir + "/agent_config.json");
                possible_paths.push_back(exe_dir + "/../agent_config.json");
            }
        }
        
        // Проверяем каждый возможный путь
        for (const auto& path : possible_paths) {
            if (filesystem::exists(path) && access(path.c_str(), R_OK) == 0) {
                if (!run_as_daemon) {
                    cout << "[КОНФИГ] Найден конфигурационный файл: " << path << endl;
                }
                return path;
            }
        }
        
        return "";
    };
    
    // Ищем конфигурационный файл
    string found_config_path = findConfigFile();
    if (found_config_path.empty()) {
        if (!run_as_daemon) {
            cerr << "Ошибка: не найден конфигурационный файл" << endl;
            cerr << "Искал в следующих местах:" << endl;
            cerr << "  - agent_config.json" << endl;
            cerr << "  - ./agent_config.json" << endl;
            cerr << "  - ../agent_config.json" << endl;
            cerr << "  - /etc/siem_agent/agent_config.json" << endl;
            cerr << "  - " << DEFAULT_CONFIG_PATH << endl;
        }
        return 1;
    }
    
    config_path = found_config_path;
    
    config = loadConfig(config_path);
    
    // Если конфиг загружен из системного расположения, но в нем не заданы пути к логам,
    // пробуем загрузить локальный конфиг
    if (config.agent_id == "agent-ubuntu-01" && config.log_paths.empty()) {
        AgentConfig local_config;
        
        // Проверяем локальные пути
        vector<string> local_paths = {
            "agent_config.json",
            "./agent_config.json",
            "../agent_config.json"
        };
        
        for (const auto& local_path : local_paths) {
            if (filesystem::exists(local_path) && access(local_path.c_str(), R_OK) == 0) {
                local_config = loadConfig(local_path);
                if (!local_config.log_paths.empty()) {
                    config = local_config;
                    if (!run_as_daemon) {
                        cout << "[КОНФИГ] Используется локальная конфигурация из: " + local_path << endl;
                    }
                    break;
                }
            }
        }
    }
    
    if (run_as_daemon) {
        config.daemon_mode = true;
    }
    
    if (!validateConfig(config)) {
        if (!config.daemon_mode) {
            cerr << "Ошибка валидации конфигурации. Завершение работы." << endl;
        }
        return 1;
    }
    
    auto makePathAbsoluteIfNeeded = [config](const string& path, const string& default_path) -> string {
        if (path.empty()) {
            return default_path;
        }
        
        if (path[0] == '/') {
            return path;
        }
        
        try {
            filesystem::path abs_path = filesystem::absolute(path);
            return abs_path.string();
        } catch (const exception& e) {
            if (!config.daemon_mode) {
                cerr << "Ошибка преобразования пути: " << e.what() << endl;
            }
            return default_path;
        }
    };
    
    config.storage_dir = makePathAbsoluteIfNeeded(config.storage_dir, "/var/lib/siem_agent/storage/");
    config.state_file = makePathAbsoluteIfNeeded(config.state_file, "/var/lib/siem_agent/state.json");
    config.log_dir = makePathAbsoluteIfNeeded(config.log_dir, "/var/log/siem_agent/");
    
    try {
        filesystem::create_directories(config.storage_dir);
        filesystem::create_directories(config.log_dir);
        filesystem::create_directories(filesystem::path(config.state_file).parent_path());
    } catch (const exception& e) {
        if (!config.daemon_mode) {
            cerr << "Ошибка создания директорий: " << e.what() << endl;
        }
        return 1;
    }
    
    if (config.daemon_mode) {
        if (isAlreadyRunning()) {
            cerr << "Агент уже запущен. Используйте --dstatus для проверки." << endl;
            return 1;
        }
        
        if (!createPidFile()) {
            cerr << "Не удалось создать PID файл" << endl;
            return 1;
        }
        
        pid_t pid = fork();
        if (pid < 0) {
            cerr << "Ошибка fork()" << endl;
            removePidFile();
            return 1;
        }
        
        if (pid > 0) {
            cout << "SIEM Agent запущен как демон с PID: " << pid << endl;
            exit(0);
        }
        
        if (setsid() < 0) {
            cerr << "Ошибка setsid()" << endl;
            removePidFile();
            return 1;
        }
        
        umask(0);
        chdir("/");
        
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        close(STDERR_FILENO);
        
        int fd = open("/dev/null", O_RDWR);
        if (fd != -1) {
            dup2(fd, STDIN_FILENO);
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            if (fd > STDERR_FILENO) {
                close(fd);
            }
        }
        
        if (!createPidFile(getpid())) {
            return 1;
        }
    } else {
        cout << endl;
        cout << "      SIEM Agent (интерактивный режим)" << endl;
        cout << endl;
    }
    
    g_logger = new RotatingLogger(config.log_dir, "agent.log", 
                                  config.log_max_size_mb, config.log_max_files,
                                  config.daemon_mode);
    
    g_logger->info("Запуск SIEM Агента...");
    g_logger->info("ID агента: " + config.agent_id);
    g_logger->info("Сервер: " + config.server_host + ":" + to_string(config.server_port));
    g_logger->info("Режим демона: " + string(config.daemon_mode ? "да" : "нет"));
    g_logger->info("Storage dir: " + config.storage_dir);
    g_logger->info("State file: " + config.state_file);
    g_logger->info("Log dir: " + config.log_dir);
    
    LocalStorage localStorage(config.storage_dir);
    FileState file_state(config.state_file);
    RingBuffer ring_buffer(config.buffer_size, &localStorage, config.agent_id);
    DBClient db_client(config.server_host, config.server_port, localStorage);
    
    LogCollector* log_collector = nullptr;
    try {
        log_collector = new LogCollector(config.log_paths, config.log_types, 
                                       config.bash_users, file_state, 
                                       ring_buffer, localStorage, db_client,
                                       config.filter_groups, config.agent_id);
    } catch (const exception& e) {
        g_logger->error("Ошибка инициализации сборщика логов: " + string(e.what()));
        delete g_logger;
        return 1;
    }
    
    g_logger->info("Агент успешно инициализирован и начал работу");

    try {
        auto last_send_time = chrono::steady_clock::now();
        auto last_retry_time = chrono::steady_clock::now();
        auto last_connection_check = chrono::steady_clock::now();
        
        vector<LogEvent> batch;
        
        if (!db_client.isServerAvailable()) {
            g_logger->warn("Сервер недоступен при старте. События будут сохраняться локально.");
        }
        
        while (g_running) {
            auto now = chrono::steady_clock::now();
            
            if (g_reload_config.load()) {
                g_logger->info("Перезагружаем конфигурацию...");
                AgentConfig new_config = loadConfig(config_path);
                if (validateConfig(new_config)) {
                    config = new_config;
                    g_logger->info("Конфигурация успешно перезагружена");
                } else {
                    g_logger->error("Ошибка валидации новой конфигурации");
                }
                g_reload_config = false;
            }
            
            auto time_since_last_check = chrono::duration_cast<chrono::seconds>(
                now - last_connection_check);
            if (time_since_last_check.count() >= config.connection_check_interval) {
                if (!db_client.isServerAvailable()) {
                    if (db_client.checkConnection()) {
                        g_logger->info("Связь с сервером восстановлена!");
                    }
                }
                last_connection_check = now;
            }
            
            if (db_client.isServerAvailable()) {
                auto time_since_last_retry = chrono::duration_cast<chrono::seconds>(
                    now - last_retry_time);
                if (time_since_last_retry.count() >= config.retry_interval) {
                    db_client.retryFailedEvents(config.agent_id);
                    last_retry_time = now;
                }
            }
            
            // Извлекаем события из буфера
            LogEvent event;
            while (ring_buffer.pop(event, false) && batch.size() < config.batch_size) {
                batch.push_back(event);
            }
            
            auto time_since_last_send = chrono::duration_cast<chrono::seconds>(now - last_send_time);
            
            bool should_send_batch = false;
            if (!batch.empty()) {
                if (batch.size() >= config.batch_size) {
                    should_send_batch = true;
                } else if (time_since_last_send.count() >= config.send_interval) {
                    should_send_batch = true;
                }
            }
            
            if (should_send_batch) {
                if (!db_client.sendBatch(batch, config.agent_id)) {
                    g_logger->error("Ошибка отправки батча");
                } else {
                    last_send_time = now;
                    batch.clear();
                }
            }
            
            static auto last_stats_time = chrono::steady_clock::now();
            if (chrono::duration_cast<chrono::seconds>(now - last_stats_time).count() >= 30) {
                g_logger->info("Статистика:");
                g_logger->info("  Размер буфера: " + to_string(ring_buffer.size()) + 
                              "/" + to_string(ring_buffer.capacity()));
                g_logger->info("  Размер батча: " + to_string(batch.size()));
                g_logger->info("  Сервер доступен: " + string(db_client.isServerAvailable() ? "да" : "нет"));
                
                if (!db_client.isServerAvailable()) {
                    localStorage.printStats();
                }
                
                last_stats_time = now;
            }
            
            this_thread::sleep_for(100ms);
        }
        
        // Отправляем оставшиеся события при остановке
        if (!batch.empty()) {
            g_logger->info("Отправка оставшегося батча из " + to_string(batch.size()) + " событий");
            db_client.sendBatch(batch, config.agent_id);
        }
        
    } catch (const exception& e) {
        g_logger->error("Критическая ошибка: " + string(e.what()));
    }

    g_logger->info("Остановка...");
    
    if (log_collector) {
        log_collector->stop();
        delete log_collector;
    }
    
    db_client.disconnect();
    
    g_logger->info("Финальная статистика:");
    localStorage.printStats();
    
    if (config.daemon_mode) {
        removePidFile();
    }
    
    delete g_logger;
    g_logger = nullptr;
    
    if (!config.daemon_mode) {
        cout << endl;
        cout << "SIEM Агент остановлен." << endl;
        cout << endl;
    }
    
    return 0;
}