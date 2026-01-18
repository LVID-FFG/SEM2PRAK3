#include <iostream>
#include <string>
#include <thread>
#include <mutex>
#include <map>
#include <queue>
#include <condition_variable>
#include <atomic>
#include <memory>
#include <vector>
#include <functional>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <csignal>
#include <cstring>
#include <iomanip>
#include <system_error>
#include <unordered_map>
#include <chrono>
#include <future>
#include <fcntl.h>
#include <algorithm>
#include <sstream>
#include "json.hpp"
#include "nosql_db.h"

using json = nlohmann::json;
using namespace std;
using namespace chrono;

constexpr int CLIENT_TIMEOUT_SEC = 300;
constexpr int MAX_THREAD_POOL_SIZE = 50;
constexpr int MAX_CONNECTIONS = 200;

// ========== КЛАСС ОЧЕРЕДИ ЗАПРОСОВ ==========

class RequestQueue {
private:
    struct QueuedRequest {
        int client_id;
        string collection_key;
        json request;
        chrono::steady_clock::time_point enqueue_time;
        promise<json> result_promise;
        
        QueuedRequest(int id, const string& key, const json& req)
            : client_id(id), collection_key(key), request(req),
              enqueue_time(chrono::steady_clock::now()) {}
    };
    
    // Очередь для каждой коллекции
    struct CollectionQueue {
        queue<QueuedRequest> waiting_requests;
        bool is_processing = false;
        thread::id processing_thread;
    };
    
    mutex queue_mutex;
    condition_variable queue_cv;
    unordered_map<string, CollectionQueue> collection_queues;
    atomic<int> total_queued_requests{0};
    atomic<int> total_processed_requests{0};
    
    string getCollectionKey(const string& db_name, const string& collection) {
        return db_name + ":" + collection;
    }
    
public:
    // Добавить запрос в очередь
    future<json> enqueueRequest(int client_id, const string& db_name, const string& collection, const json& request) {
        string collection_key = getCollectionKey(db_name, collection);
        
        promise<json> prom;
        auto fut = prom.get_future();
        
        {
            lock_guard<mutex> lock(queue_mutex);
            
            QueuedRequest qr(client_id, collection_key, request);
            qr.result_promise = move(prom);
            
            collection_queues[collection_key].waiting_requests.push(move(qr));
            total_queued_requests++;
            
            cout << "[ОЧЕРЕДЬ] Запрос добавлен в очередь для " << collection_key 
                 << " (в очереди: " << collection_queues[collection_key].waiting_requests.size() 
                 << ", всего: " << total_queued_requests << ")" << endl;
            
            // Будим один поток для обработки
            queue_cv.notify_one();
        }
        
        return fut;
    }
    
    // Получить следующий запрос для обработки (блокирующий)
    QueuedRequest getNextRequest() {
        unique_lock<mutex> lock(queue_mutex);
        
        // Ждём, пока появится запрос в любой очереди
        queue_cv.wait(lock, [this] {
            for (auto& pair : collection_queues) {
                if (!pair.second.waiting_requests.empty() && !pair.second.is_processing) {
                    return true;
                }
            }
            return false;
        });
        
        // Находим первую непустую и необрабатываемую очередь
        for (auto& pair : collection_queues) {
            auto& col_queue = pair.second;
            if (!col_queue.waiting_requests.empty() && !col_queue.is_processing) {
                col_queue.is_processing = true;
                col_queue.processing_thread = this_thread::get_id();
                
                QueuedRequest qr = move(col_queue.waiting_requests.front());
                col_queue.waiting_requests.pop();
                
                total_processed_requests++;
                total_queued_requests--;
                
                auto wait_time = duration_cast<milliseconds>(
                    steady_clock::now() - qr.enqueue_time);
                
                cout << "[ОЧЕРЕДЬ] Запрос взят из очереди " << pair.first 
                     << " (ждал: " << wait_time.count() << "мс, "
                     << "в очереди осталось: " << col_queue.waiting_requests.size() << ")" << endl;
                
                return qr;
            }
        }
        
        throw runtime_error("No request available");
    }
    
    // Завершить обработку запроса
    void completeRequest(const string& db_name, const string& collection, 
                         const json& result) {
        string collection_key = getCollectionKey(db_name, collection);
        
        lock_guard<mutex> lock(queue_mutex);
        
        auto it = collection_queues.find(collection_key);
        if (it != collection_queues.end()) {
            it->second.is_processing = false;
            
            cout << "[ОЧЕРЕДЬ] Запрос для " << collection_key << " завершён" << endl;
            
            // Будим другие потоки
            queue_cv.notify_all();
        }
    }
    
    // Получить статистику очереди
    void printQueueStats() {
        lock_guard<mutex> lock(queue_mutex);
        
        cout << endl << "СТАТИСТИКА ОЧЕРЕДИ" << endl;
        cout << "Всего запросов в системе: " << total_queued_requests << endl;
        cout << "Всего обработано: " << total_processed_requests << endl;
        
        for (const auto& pair : collection_queues) {
            const auto& col_queue = pair.second;
            cout << "  " << pair.first << ": " << col_queue.waiting_requests.size() << " в очереди, " << (col_queue.is_processing ? "обрабатывается" : "свободна") << endl;
        }
        cout << endl;
    }
    
    // Очистить очередь (при завершении)
    void clear() {
        lock_guard<mutex> lock(queue_mutex);
        collection_queues.clear();
        total_queued_requests = 0;
    }
};

// ========== ПУЛ ПОТОКОВ ==========

class ThreadPool {
private:
    vector<thread> workers;
    atomic<bool> stop;
    
public:
    ThreadPool(size_t threads, function<void()> worker_func) : stop(false) {
        for (size_t i = 0; i < threads; ++i) {
            workers.emplace_back([this, worker_func] {
                while (!stop) {
                    try {
                        worker_func();
                    } catch (const exception& e) {
                        cerr << "[ПУЛ] Ошибка в рабочем потоке: " << e.what() << endl;
                    }
                }
            });
        }
    }
    
    ~ThreadPool() {
        stop = true;
        for (thread& worker : workers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
    }
};

// ========== МЕНЕДЖЕР БЛОКИРОВОК ==========

class LockManager {
private:
    mutable mutex lock_map_mutex;
    unordered_map<string, unique_ptr<mutex>> collection_locks;
    
    string getLockKey(const string& db_name, const string& collection) {
        return db_name + ":" + collection;
    }
    
public:
    mutex* getLock(const string& db_name, const string& collection) {
        lock_guard<mutex> lock(lock_map_mutex);
        string key = getLockKey(db_name, collection);
        
        if (collection_locks.find(key) == collection_locks.end()) {
            collection_locks[key] = make_unique<mutex>();
        }
        
        return collection_locks[key].get();
    }
};

// ========== МЕНЕДЖЕР БАЗ ДАННЫХ ==========

class DatabaseManager {
private:
    mutable mutex db_map_mutex;
    unordered_map<string, unique_ptr<NoSQLDatabase>> databases;
    
public:
    NoSQLDatabase* getDatabase(const string& db_name, const string& collection) {
        lock_guard<mutex> lock(db_map_mutex);
        string key = db_name + ":" + collection;
        
        auto it = databases.find(key);
        if (it == databases.end()) {
            databases[key] = make_unique<NoSQLDatabase>(db_name, collection);
            return databases[key].get();
        }
        
        return it->second.get();
    }
    
    void saveAll() {
        lock_guard<mutex> lock(db_map_mutex);
        for (auto& db_pair : databases) {
            db_pair.second->save();
        }
    }
};

// ========== ОБРАБОТЧИК ЗАПРОСОВ ==========

class RequestProcessor {
private:
    LockManager lock_manager;
    DatabaseManager db_manager;
    RequestQueue& request_queue;
    
    string sanitizeJsonString(const string& input) {
        string sanitized;
        sanitized.reserve(input.length()); // Резервируем место для эффективности

        for (char c : input) {
            // Оставляем только печатаемые ASCII символы и основные управляющие (\n, \r, \t)
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c <= 0x7E)) {
                sanitized += c;
            } else {
                // Для управляющих символов < 0x20, экранируем как \uXXXX
                sanitized += "\\u";
                sanitized += "000" + to_string(static_cast<int>(c));
            }
        }
        return sanitized;
    }

    string executeDatabaseOperation(NoSQLDatabase* db, const string& operation, const json& request) {
        try {
            if (operation == "insert") {
                if (!request.contains("data")) {
                    return "Ошибка: для операции insert требуется поле data";
                }
                json data_to_insert = request["data"]; // Получаем объект JSON
                
                // Рекурсивно обходим объект и санитизируем строки
                function<void(json&)> sanitize_recursive = [&](json& j) {
                    if (j.is_string()) {
                        j = sanitizeJsonString(j.get<string>());
                    } else if (j.is_object()) {
                        for (auto& el : j.items()) {
                            sanitize_recursive(el.value());
                        }
                    } else if (j.is_array()) {
                        for (auto& el : j) {
                            sanitize_recursive(el);
                        }
                    }
                    // Числа, bool, null остаются без изменений
                };

                sanitize_recursive(data_to_insert);

                string data_str = data_to_insert.dump(); // Теперь сериализуем очищенный объект
                return db->insert(data_str);
            }
            else if (operation == "find") {
                if (!request.contains("query")) {
                    return "Ошибка: для операции find требуется поле query";
                }
                string query_str = request["query"].dump();
                return db->find(query_str);
            }
            else if (operation == "delete") {
                if (!request.contains("query")) {
                    return "Ошибка: для операции delete требуется поле query";
                }
                string query_str = request["query"].dump();
                return db->remove(query_str);
            }
            else if (operation == "create_index") {
                if (!request.contains("data")) {
                    return "Ошибка: для операции create_index требуется поле data";
                }
                string field_name = request["data"].get<string>();
                int degree = 3;
                if (request.contains("degree")) {
                    degree = request["degree"].get<int>();
                }
                return db->createIndex(field_name, degree);
            }
            else {
                return "Неизвестная операция: " + operation;
            }
        } catch (const exception& e) {
            return string("Ошибка выполнения операции: ") + e.what();
        }
    }
    
public:
    RequestProcessor(RequestQueue& rq) : request_queue(rq) {}
    
    // Основной метод обработки запроса (вызывается из рабочего потока)
    void processNextRequest() {
        try {
            // 1. Получаем следующий запрос из очереди (блокирующий)
            auto qr = request_queue.getNextRequest();
            
            // 2. Парсим запрос
            const json& request = qr.request;
            string db_name = request["database"];
            string operation = request["operation"];
            string collection = request.contains("collection") ? request["collection"].get<string>() : "default";
            
            // 3. Получаем блокировку для этой коллекции
            mutex* collection_lock = lock_manager.getLock(db_name, collection);
            
            // 4. Захватываем блокировку
            lock_guard<mutex> lock(*collection_lock);
            
            // 5. Получаем базу данных
            NoSQLDatabase* db = db_manager.getDatabase(db_name, collection);
            if (!db) {
                json error_response = {
                    {"status", "error"},
                    {"message", "Не удалось получить доступ к базе данных"}
                };
                qr.result_promise.set_value(error_response);
                return;
            }
            
            // 6. Выполняем операцию
            string result = executeDatabaseOperation(db, operation, request);
            
            // 7. Сохраняем для операций записи
            if (operation == "insert" || operation == "delete" || operation == "create_index") {
                db->save();
            }
            
            // 8. Формируем ответ
            json response;
            
            if (operation == "find") {
                // Для find возвращаем данные в поле "data" как в задании
                try {
                    // Пытаемся извлечь данные из результата
                    response = {
                        {"status", "success"},
                        {"message", result},
                        {"data", json::array()}, // Пустой массив, т.к. данные в message
                        {"count", 0}
                    };
                } catch (...) {
                    response = {
                        {"status", "success"},
                        {"message", result},
                        {"data", json::array()},
                        {"count", 0}
                    };
                }
            } else {
                response = {
                    {"status", "success"},
                    {"message", result}
                };
            }
            
            // 9. Отправляем результат обратно через promise
            qr.result_promise.set_value(response);
            
            // 10. Отмечаем завершение обработки
            request_queue.completeRequest(db_name, collection, response);
            
        } catch (const exception& e) {
            cerr << "[ОБРАБОТЧИК] Ошибка: " << e.what() << endl;
        }
    }
    
    // Метод для прямого вызова (для совместимости)
    json processRequestDirect(const json& request) {
        try {
            if (!request.contains("database") || !request.contains("operation")) {
                return {
                    {"status", "error"},
                    {"message", "Отсутствуют обязательные поля: database и operation"}
                };
            }
            
            string db_name = request["database"];
            string operation = request["operation"];
            string collection = request.contains("collection") ? request["collection"].get<string>() : "default";
            
            // Получаем блокировку
            mutex* collection_lock = lock_manager.getLock(db_name, collection);
            lock_guard<mutex> lock(*collection_lock);
            
            // Получаем базу данных
            NoSQLDatabase* db = db_manager.getDatabase(db_name, collection);
            if (!db) {
                return {
                    {"status", "error"},
                    {"message", "Не удалось получить доступ к базе данных"}
                };
            }
            
            // Выполняем операцию
            string result = executeDatabaseOperation(db, operation, request);
            
            // Сохраняем для операций записи
            if (operation == "insert" || operation == "delete" || operation == "create_index") {
                db->save();
            }
            
            return {
                {"status", "success"},
                {"message", result}
            };
            
        } catch (const json::exception& e) {
            return {
                {"status", "error"},
                {"message", string("Ошибка JSON: ") + e.what()}
            };
        } catch (const exception& e) {
            return {
                {"status", "error"},
                {"message", string("Ошибка: ") + e.what()}
            };
        }
    }
};

// ========== КЛАСС СЕРВЕРА ==========

class DBServer {
private:
    int port;
    int server_socket;
    atomic<bool> is_running;
    RequestQueue request_queue;
    RequestProcessor processor;
    unique_ptr<ThreadPool> thread_pool;
    thread accept_thread;
    thread stats_thread;
    atomic<int> active_connections{0};
    atomic<int> client_counter{0};
    
    //  буфер для хранения фрагментов данных от клиента
    unordered_map<int, string> client_buffers; // client_id -> накопленный буфер
    mutable mutex client_buffers_mutex; // защищаем доступ к client_buffers

    void processReceivedLines(int client_id, const string& full_data, int client_socket) {
        istringstream iss(full_data);
        string line;
        while (getline(iss, line)) {
            if (line.empty()) continue;

            cout << "[DEBUG] Обрабатываем строку: " << line << endl;

            try {
                json request = json::parse(line);

                // Проверяем, является ли это пакетом от SIEM агента
                if (request.contains("agent_id") && request.contains("events")) {
                    // Это пакет от агента
                    string agent_id = request["agent_id"].get<string>();
                    json events = request["events"];

                    cout << "[СЕРВЕР] Получен пакет от агента " << agent_id << ", событий: " << events.size() << endl;

                    // Обрабатываем каждое событие в пакете
                    for (const auto& event : events) {
                        json insert_request = {
                            {"database", "default_db"},
                            {"collection", "security_events"}, // Коллекция по умолчанию для событий SIEM
                            {"operation", "insert"},
                            {"data", event}
                        };

                        cout << "[СЕРВЕР] Обработка события: " << event.value("event_type", "unknown") << endl;

                        // Добавляем в очередь
                        auto result_future = request_queue.enqueueRequest(client_id, "default_db", "security_events", insert_request);

                        json response;
                        try {
                            auto status = result_future.wait_for(chrono::seconds(60));
                            if (status == future_status::ready) {
                                response = result_future.get();
                            } else {
                                response = {
                                    {"status", "error"},
                                    {"message", "Таймаут обработки запроса (60 секунд)"}
                                };
                            }
                        } catch (const exception& e) {
                            response = {
                                {"status", "error"},
                                {"message", string("Ошибка обработки: ") + e.what()}
                            };
                        }
                        if(response["status"] == "error") {
                            cerr << "[СЕРВЕР] Ошибка вставки события от агента " << agent_id << ": " << response["message"] << endl;
                        } else {
                            cout << "[СЕРВЕР] Событие от агента " << agent_id << " успешно обработано." << endl;
                        }
                    }
                } else {
                    // Это стандартный запрос (не от агента)
                    // Проверяем обязательные поля
                    if (!request.contains("database") || !request.contains("operation")) {
                        json error_response = {
                            {"status", "error"},
                            {"message", "Отсутствуют обязательные поля: database и operation"}
                        };
                        sendResponse(client_socket, error_response);
                        continue;
                    }

                    string db_name = request["database"];
                    string operation = request["operation"];
                    string collection = request.contains("collection") ? request["collection"].get<string>() : "default";

                    cout << "[ЗАПРОС] #" << client_id << ": " << operation << " для " << db_name << "/" << collection << endl;

                    // Добавляем client_id в запрос для отслеживания
                    request["_client_id"] = client_id;

                    // 1. ДОБАВЛЯЕМ ЗАПРОС В ОЧЕРЕДЬ
                    auto result_future = request_queue.enqueueRequest(client_id, db_name, collection, request);

                    // 2. ЖДЁМ РЕЗУЛЬТАТ (асинхронно)
                    json response;
                    try {
                        // Ждём с таймаутом
                        auto status = result_future.wait_for(chrono::seconds(60));
                        if (status == future_status::ready) {
                            response = result_future.get();
                        } else {
                            response = {
                                {"status", "error"},
                                {"message", "Таймаут обработки запроса (60 секунд)"}
                            };
                        }
                    } catch (const exception& e) {
                        response = {
                            {"status", "error"},
                            {"message", string("Ошибка обработки: ") + e.what()}
                        };
                    }

                    // 3. ОТПРАВЛЯЕМ ОТВЕТ КЛИЕНТУ
                    sendResponse(client_socket, response);
                }
            } catch (const json::exception& e) {
                 // Если не удалось распарсить строку как JSON
                 json error_response = {
                     {"status", "error"},
                     {"message", string("Ошибка JSON: ") + e.what()}
                 };
                 cerr << "[JSON] Ошибка от #" << client_id << ": " << e.what() << " в строке: '" << line << "'" << endl;
                 // sendResponse(client_socket, error_response); // Не отправляем ответ на ошибку от агента
                 // Продолжаем обработку следующей строки
            } catch (const exception& e) {
                 // Перехватываем любые другие исключения, которые могут возникнуть
                 cerr << "[ОБРАБОТКА] Неожиданная ошибка от #" << client_id << ": " << e.what() << " в строке: '" << line << "'" << endl;
            }
        }
    }


    void handleClient(int client_socket, sockaddr_in client_addr, int client_id) {
        active_connections++;

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(client_addr.sin_addr), client_ip, INET_ADDRSTRLEN);
        int client_port = ntohs(client_addr.sin_port);

        cout << "[КЛИЕНТ] #" << client_id << " (" << client_ip << ":" << client_port
             << ") подключился. Активных: " << active_connections << endl;

        char buffer[65536];

        try {
            while (is_running) {
                memset(buffer, 0, sizeof(buffer));

                // Устанавливаем таймаут
                timeval timeout;
                timeout.tv_sec = CLIENT_TIMEOUT_SEC;
                timeout.tv_usec = 0;
                setsockopt(client_socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

                // Получаем данные
                int bytes_received = recv(client_socket, buffer, sizeof(buffer) - 1, 0);

                if (bytes_received <= 0) {
                    if (bytes_received == 0) {
                        cout << "[КЛИЕНТ] #" << client_id << " отключился" << endl;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            cout << "[КЛИЕНТ] Таймаут #" << client_id << endl;
                        } else {
                            cerr << "[КЛИЕНТ] Ошибка от #" << client_id << ": " << strerror(errno) << endl;
                        }
                    }
                    break; // Выходим из цикла при отключении или ошибке
                }

                string incoming_data(buffer, bytes_received);

                {
                    lock_guard<mutex> lock(client_buffers_mutex);
                    client_buffers[client_id] += incoming_data; // Добавляем полученные данные к буферу клиента
                }

                // Извлекаем буфер для этого клиента для обработки
                string full_data;
                {
                    lock_guard<mutex> lock(client_buffers_mutex);
                    cout << "[DEBUG] Буфер клиента " << client_id << ": '" << client_buffers[client_id] << "'" << endl;
                    // Проверяем, есть ли в буфере полные строки (заканчивающиеся на \n)
                    size_t last_newline = client_buffers[client_id].find_last_of('\n');
                    if (last_newline != string::npos) {
                        // Берём часть до последнего \n (включая \n) для обработки
                        full_data = client_buffers[client_id].substr(0, last_newline + 1);
                        // Сохраняем остаток в буфере
                        client_buffers[client_id] = client_buffers[client_id].substr(last_newline + 1);
                        cout << "[DEBUG] Обрабатываем: '" << full_data << "', остаток: '" << client_buffers[client_id] << "'" << endl;
                    } else {
                        // Нет завершённых строк, ждём дальше
                        cout << "[DEBUG] Нет \\n, ждём..." << endl;
                        continue;
                    }
                }

                // Обрабатываем полученные полные строки
                processReceivedLines(client_id, full_data, client_socket);

            } // while (is_running)
        } catch (const exception& e) {
            cerr << "[ОШИБКА] Критическая ошибка для клиента #" << client_id << ": " << e.what() << endl;
        }

        // После выхода из цикла, удаляем буфер клиента
        {
            lock_guard<mutex> lock(client_buffers_mutex);
            client_buffers.erase(client_id);
        }

        close(client_socket);
        active_connections--;
        cout << "[КЛИЕНТ] Соединение закрыто: #" << client_id
             << ". Активных: " << active_connections << endl;
    }

    
    void sendResponse(int client_socket, const json& response) {
        try {
            string response_str = response.dump() + "\n";
            int bytes_sent = send(client_socket, response_str.c_str(), response_str.length(), 0);
            if (bytes_sent <= 0) {
                cerr << "[ОТВЕТ] Ошибка отправки клиенту" << endl;
            }
        } catch (const exception& e) {
            cerr << "[ОТВЕТ] Ошибка формирования ответа: " << e.what() << endl;
        }
    }
    
    void statsWorker() {
        while (is_running) {
            this_thread::sleep_for(chrono::seconds(30));
            if (is_running) {
                request_queue.printQueueStats();
            }
        }
    }
    
public:
    DBServer(int p = 8080) : port(p), server_socket(-1), is_running(false), processor(request_queue) {}
    
    ~DBServer() {
        stop();
    }
    
    bool start() {
        server_socket = socket(AF_INET, SOCK_STREAM, 0);
        if (server_socket < 0) {
            cerr << "[СЕРВЕР] Ошибка создания сокета: " << strerror(errno) << endl;
            return false;
        }
        
        int opt = 1;
        if (setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
            cerr << "[СЕРВЕР] Ошибка SO_REUSEADDR: " << strerror(errno) << endl;
        }
        
        sockaddr_in server_addr;
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_addr.s_addr = INADDR_ANY;
        server_addr.sin_port = htons(port);
        
        if (bind(server_socket, (sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
            cerr << "[СЕРВЕР] Ошибка привязки порта " << port << ": " << strerror(errno) << endl;
            close(server_socket);
            return false;
        }
        
        if (listen(server_socket, MAX_CONNECTIONS) < 0) {
            cerr << "[СЕРВЕР] Ошибка listen: " << strerror(errno) << endl;
            close(server_socket);
            return false;
        }
        
        is_running = true;
        
        // Создаем пул потоков для обработки запросов из очереди
        thread_pool = make_unique<ThreadPool>(MAX_THREAD_POOL_SIZE, [this]() { processor.processNextRequest(); });
        
        // Поток для статистики
        stats_thread = thread([this]() { statsWorker(); });
        
        accept_thread = thread([this]() {
            cout << "[СЕРВЕР] Запущен на порту " << port << endl;
            cout << "[СЕРВЕР] Пул потоков: " << MAX_THREAD_POOL_SIZE << " потоков" << endl;
            cout << "[СЕРВЕР] Используется очередь запросов" << endl;
            cout << "[СЕРВЕР] Ожидание подключений..." << endl;
            
            while (is_running) {
                sockaddr_in client_addr;
                socklen_t client_len = sizeof(client_addr);
                
                int client_socket = accept(server_socket, (sockaddr*)&client_addr, &client_len);
                
                if (client_socket < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        this_thread::sleep_for(chrono::milliseconds(10));
                        continue;
                    }
                    
                    if (is_running) {
                        cerr << "[СЕРВЕР] Ошибка accept: " << strerror(errno) << endl;
                    }
                    continue;
                }
                
                int client_id = ++client_counter;
                
                // Обрабатываем клиента в отдельном потоке
                thread client_thread([this, client_socket, client_addr, client_id]() {
                    this->handleClient(client_socket, client_addr, client_id);
                });
                client_thread.detach();
            }
        });
        
        return true;
    }
    
    void stop() {
        if (!is_running) return;
        
        cout << "[СЕРВЕР] Остановка..." << endl;
        is_running = false;
        
        if (server_socket >= 0) {
            shutdown(server_socket, SHUT_RDWR);
            close(server_socket);
            server_socket = -1;
        }
        
        if (accept_thread.joinable()) {
            accept_thread.join();
        }
        
        if (stats_thread.joinable()) {
            stats_thread.join();
        }
        
        thread_pool.reset();
        request_queue.clear();
        
        cout << "[СЕРВЕР] Остановлен" << endl;
    }
    
    bool isRunning() const {
        return is_running;
    }
};

// ========== ГЛОБАЛЬНЫЕ ПЕРЕМЕННЫЕ ДЛЯ СИГНАЛОВ ==========

DBServer* global_server = nullptr;

void signalHandler(int signum) {
    cout << endl << "[СИГНАЛ] Получен сигнал " << signum << endl;
    if (global_server && global_server->isRunning()) {
        global_server->stop();
    }
    exit(signum);
}


int main(int argc, char* argv[]) {
    if (argc < 2) {
        cout << "Использование: " << argv[0] << " <port>" << endl;
        cout << "Пример: " << argv[0] << " 8080" << endl;
        return 1;
    }
    
    int port;
    try {
        port = stoi(argv[1]);
        if (port < 1 || port > 65535) {
            cout << "Ошибка: порт должен быть в диапазоне 1-65535" << endl;
            return 1;
        }
    } catch (const exception& e) {
        cout << "Ошибка: неверный номер порта" << endl;
        return 1;
    }
    
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);
    
    DBServer server(port);
    global_server = &server;
    
    cout << endl;
    cout << "   NoSQL Database Server" << endl;
    cout << "   Порт: " << port << endl;
    cout << "   Макс. потоков: " << MAX_THREAD_POOL_SIZE << endl;
    cout << endl;
    
    if (!server.start()) {
        cout << "Не удалось запустить сервер" << endl;
        return 1;
    }
    
    cout << "[СЕРВЕР] Сервер успешно запущен" << endl;
    
    // Главный цикл ожидания
    while (server.isRunning()) {
        this_thread::sleep_for(chrono::seconds(1));
    }
    
    return 0;
}