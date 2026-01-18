#include "nosql_db.h"
#include <iostream>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <set>

using namespace std;

size_t NoSQLDatabase::generateId() {
    return nextId++;
}

void NoSQLDatabase::saveToDisk() {
    ofstream file(filePath);
    if (file.is_open()) {
        // Конвертируем хешмапу в вектор JSON для сохранения
        json j_docs = json::array();
        for (const auto& [id, doc] : documents) {
            j_docs.push_back(doc);
        }
        file << j_docs.dump(4);
        cout << "[СУБД] Документы сохранены в " << filePath 
             << " (всего: " << documents.size() << ")" << endl;
    } else {
        throw runtime_error("Не удалось открыть файл для записи: " + filePath);
    }
}

void NoSQLDatabase::loadFromDisk() {
    ifstream file(filePath);
    if (file.is_open()) {
        json j_loaded;
        file >> j_loaded;
        
        documents.clear(); // Очищаем хешмапу
        nextId = 0;
        
        if (j_loaded.is_array()) {
            for (const auto& doc : j_loaded) {
                if (doc.contains("_id") && doc["_id"].is_number_unsigned()) {
                    size_t id = doc["_id"];
                    documents[id] = doc; // Сохраняем в хешмапу по ID
                    
                    if (id >= nextId) {
                        nextId = id + 1;
                    }
                } else {
                    // Если у документа нет ID, генерируем новый
                    size_t id = generateId();
                    json new_doc = doc;
                    new_doc["_id"] = id;
                    documents[id] = new_doc;
                }
            }
        } else {
            // Если файл пуст или не содержит массив, инициализируем пустую хешмапу
            documents.clear();
            nextId = 0;
        }
        
        cout << "[СУБД] Документы загружены из " << filePath 
             << ", загружено: " << documents.size() 
             << ", nextId = " << nextId << endl;
    } else {
        // Если файл не существует, инициализируем пустую хешмапу
        documents.clear();
        nextId = 0;
        cout << "[СУБД] Файл " << filePath << " не найден, создаём новую коллекцию." << endl;
    }
}

const json* NoSQLDatabase::getDocument(size_t id) const {
    auto it = documents.find(id);
    if (it != documents.end()) {
        return &(it->second);
    }
    return nullptr;
}

bool NoSQLDatabase::matchesCondition(const json& doc, const json& condition) const {
    if (!condition.is_object()) {
        return false; // Условие должно быть объектом
    }

    for (auto& [key, value] : condition.items()) {
        if (key == "$and") {
            if (value.is_array()) {
                for (const auto& sub_condition : value) {
                    if (!matchesCondition(doc, sub_condition)) {
                        return false;
                    }
                }
            }
        } else if (key == "$or") {
            if (value.is_array()) {
                bool any_match = false;
                for (const auto& sub_condition : value) {
                    if (matchesCondition(doc, sub_condition)) {
                        any_match = true;
                        break;
                    }
                }
                if (!any_match) {
                    return false;
                }
            }
        } else {
            // Простое сравнение поле-значение или использование операторов
            if (value.is_object()) {
                // Обработка операторов ($eq, $gt, $lt, $like, $in)
                for (auto& [op_key, op_val] : value.items()) {
                    json doc_field_value;
                    if (doc.contains(key)) {
                        doc_field_value = doc[key];
                    } else {
                        // Поле не найдено в документе
                        if (op_key != "$eq" || !op_val.is_null()) {
                            return false; // Не удовлетворяет условию
                        }
                        continue; // $eq null на отсутствующем поле
                    }

                    if (op_key == "$eq") {
                        if (doc_field_value != op_val) return false;
                    } else if (op_key == "$ne") {
                        if (doc_field_value == op_val) return false;
                    } else if (op_key == "$gt") {
                        if (!doc_field_value.is_number() || !(doc_field_value > op_val)) return false;
                    } else if (op_key == "$lt") {
                        if (!doc_field_value.is_number() || !(doc_field_value < op_val)) return false;
                    } else if (op_key == "$gte") {
                        if (!doc_field_value.is_number() || !(doc_field_value >= op_val)) return false;
                    } else if (op_key == "$lte") {
                        if (!doc_field_value.is_number() || !(doc_field_value <= op_val)) return false;
                    } else if (op_key == "$in") {
                        if (!op_val.is_array() || std::find(op_val.begin(), op_val.end(), doc_field_value) == op_val.end()) {
                            return false;
                        }
                    } else if (op_key == "$like") {
                         if (!doc_field_value.is_string() || string(doc_field_value).find(op_val.get<string>()) == string::npos) {
                             return false;
                         }
                    }
                }
            } else {
                // Прямое сравнение значения
                if (!doc.contains(key) || doc[key] != value) {
                    return false;
                }
            }
        }
    }
    return true;
}

// Список полей, для которых нужно автоматически создавать индексы
const set<string> AUTO_INDEX_FIELDS = {
    "event_type",
    "severity", 
    "user",
    "source",
    "process",
    "hostname"
};

// Проверяет, нужно ли автоматически создать индекс для поля
bool shouldAutoIndexField(const string& field_name) {
    return AUTO_INDEX_FIELDS.find(field_name) != AUTO_INDEX_FIELDS.end();
}

vector<json> NoSQLDatabase::findDocumentsInternal(const json& condition) const {
    vector<json> results;
    
    // Пытаемся использовать индекс для любых условий
    if (condition.is_object()) {
        // Для каждого условия в запросе
        for (auto& [key, value] : condition.items()) {
            // Для простых условий (field = value) или с оператором $eq
            if (!value.is_object() && !value.is_array()) {
                // Пытаемся найти через индекс B-дерева
                string value_str = value.dump(); // Преобразуем значение в строку
                if (!value.is_string()) {
                    // Убираем кавычки для нестроковых значений
                    if (value_str.size() >= 2 && value_str.front() == '"' && value_str.back() == '"') {
                        value_str = value_str.substr(1, value_str.size() - 2);
                    }
                }
                
                // Временно убираем const для вызова findWithIndex
                IndexManager& mutable_index_manager = const_cast<IndexManager&>(indexManager);
                auto doc_ids = mutable_index_manager.findWithIndex(key, value_str);
                
                if (!doc_ids.empty()) {
                    cout << "[ИНДЕКС] Используется B-дерево индекс для поля '" << key << "' = '" << value_str << "' (найдено " << doc_ids.size() << " ID)" << endl;
                    
                    for (size_t doc_id : doc_ids) {
                        // Ищем документ в хешмапе по ID
                        auto it = documents.find(doc_id);
                        if (it != documents.end()) {
                            // Проверяем полное условие на случай ложных срабатываний
                            if (matchesCondition(it->second, condition)) {
                                results.push_back(it->second);
                            }
                        }
                    }
                    return results;
                }
            }
            // Для условий с оператором $eq внутри объекта
            else if (value.is_object() && value.contains("$eq")) {
                string value_str = value["$eq"].dump();
                if (!value["$eq"].is_string() && value_str.size() >= 2 && 
                    value_str.front() == '"' && value_str.back() == '"') {
                    value_str = value_str.substr(1, value_str.size() - 2);
                }
                
                IndexManager& mutable_index_manager = const_cast<IndexManager&>(indexManager);
                auto doc_ids = mutable_index_manager.findWithIndex(key, value_str);
                
                if (!doc_ids.empty()) {
                    cout << "[ИНДЕКС] Используется B-дерево индекс для поля '" << key 
                              << "' $eq '" << value_str << "' (найдено " << doc_ids.size() << " ID)" << endl;
                    
                    for (size_t doc_id : doc_ids) {
                        auto it = documents.find(doc_id);
                        if (it != documents.end() && matchesCondition(it->second, condition)) {
                            results.push_back(it->second);
                        }
                    }
                    return results;
                }
            }
        }
    }
    
    // Если индекс не сработал, делаем полное сканирование хешмапы
    cout << "[ИНДЕКС] Индекс не использован, полное сканирование (" << documents.size() << " документов)" << endl;
    for (const auto& [id, doc] : documents) {
        if (matchesCondition(doc, condition)) {
            results.push_back(doc);
        }
    }
    
    return results;
}

NoSQLDatabase::NoSQLDatabase(const string& name, const string& coll_name) 
    : dbName(name), collectionName(coll_name), indexManager(name) {
    
    // Создаём директорию базы данных
    system(("mkdir -p " + dbName).c_str());
    filePath = dbName + "/" + collectionName + ".json";

    load(); // Загружаем при инициализации
    
    // Автоматически создаем индексы для основных полей
    if (!documents.empty()) {
        cout << "[СУБД] Автоматическое создание индексов для основных полей..." << endl;
        
        // Собираем все поля из документов
        set<string> all_fields;
        for (const auto& [id, doc] : documents) {
            for (auto& [key, value] : doc.items()) {
                if (shouldAutoIndexField(key)) {
                    all_fields.insert(key);
                }
            }
        }
        
        // Создаем индексы для найденных полей
        for (const auto& field : all_fields) {
            if (!indexManager.hasIndex(field)) {
                cout << "[СУБД] Создаю индекс для поля: " << field << endl;
                indexManager.createIndex(field, 3);
                
                // Построим индекс на основе существующих документов
                int indexed_count = 0;
                for (const auto& [doc_id, doc] : documents) {
                    if (doc.contains(field)) {
                        // Получаем значение поля как строку
                        string value_str;
                        const auto& field_value = doc[field];
                        
                        if (field_value.is_string()) {
                            value_str = field_value.get<string>();
                        } else if (field_value.is_number_integer()) {
                            value_str = to_string(field_value.get<int>());
                        } else if (field_value.is_number_float()) {
                            ostringstream oss;
                            oss << fixed << setprecision(6) << field_value.get<double>();
                            value_str = oss.str();
                        } else if (field_value.is_boolean()) {
                            value_str = field_value.get<bool>() ? "true" : "false";
                        } else if (field_value.is_null()) {
                            value_str = "null";
                        } else {
                            value_str = field_value.dump();
                        }
                        
                        // Добавляем в индекс
                        IndexEntry entry(value_str, doc_id);
                        auto btree_index = indexManager.getIndex(field);
                        if (btree_index) {
                            btree_index->insert(entry);
                            indexed_count++;
                        }
                    }
                }
                cout << "[СУБД]   Проиндексировано " << indexed_count << " документов" << endl;
            }
        }
        
        indexManager.saveAllIndexes();
        cout << "[СУБД] Индексы сохранены" << endl;
    }
}

NoSQLDatabase::~NoSQLDatabase() {
    save();
}

string NoSQLDatabase::createIndex(const string& field_name, int degree) {
    try {
        // Создаем B-дерево индекс
        bool created = indexManager.createIndex(field_name, degree);
        if (!created) {
            return "Индекс для поля " + field_name + " уже существует";
        }
        
        // Построим индекс на основе существующих документов
        int indexed_count = 0;
        for (const auto& [doc_id, doc] : documents) {
            if (doc.contains(field_name)) {
                // Получаем значение поля как строку
                string value_str;
                const auto& field_value = doc[field_name];
                
                if (field_value.is_string()) {
                    value_str = field_value.get<string>();
                } else if (field_value.is_number_integer()) {
                    value_str = to_string(field_value.get<int>());
                } else if (field_value.is_number_float()) {
                    ostringstream oss;
                    oss << fixed << setprecision(6) << field_value.get<double>();
                    value_str = oss.str();
                } else if (field_value.is_boolean()) {
                    value_str = field_value.get<bool>() ? "true" : "false";
                } else if (field_value.is_null()) {
                    value_str = "null";
                } else {
                    value_str = field_value.dump();
                }
                
                // Создаем IndexEntry и добавляем в B-дерево
                IndexEntry entry(value_str, doc_id);
                
                // Получаем индекс и добавляем запись
                auto btree_index = indexManager.getIndex(field_name);
                if (btree_index) {
                    btree_index->insert(entry);
                    indexed_count++;
                }
            }
        }
        
        // Сохраняем индексы
        indexManager.saveAllIndexes();
        
        return "B-дерево индекс успешно создан для поля: " + field_name + " (проиндексировано " + to_string(indexed_count) + " документов)";
    } catch (const exception& e) {
        return string("Ошибка создания B-дерева индекса: ") + e.what();
    }
}

string NoSQLDatabase::insert(const string& jsonStr) {
    try {
        json new_doc = json::parse(jsonStr);
        size_t id = generateId();
        new_doc["_id"] = id; // Добавляем ID в документ

        // Вставляем документ в хешмапу
        documents[id] = new_doc;

        // Автоматически создаем индексы для новых полей, если нужно
        for (auto& [field_name, _] : new_doc.items()) {
            if (shouldAutoIndexField(field_name) && !indexManager.hasIndex(field_name)) {
                cout << "[СУБД] Автоматическое создание индекса для нового поля: " << field_name << endl;
                indexManager.createIndex(field_name, 3);
            }
        }

        // Обновляем B-дерево индексы для проиндексированных полей
        auto indexes = indexManager.getAllIndexes();
        for (const auto& [field_name, btree_index] : indexes) {
            if (new_doc.contains(field_name)) {
                // Получаем значение поля как строку
                string value_str;
                const auto& field_value = new_doc[field_name];
                
                if (field_value.is_string()) {
                    value_str = field_value.get<string>();
                } else if (field_value.is_number_integer()) {
                    value_str = to_string(field_value.get<int>());
                } else if (field_value.is_number_float()) {
                    ostringstream oss;
                    oss << fixed << setprecision(6) << field_value.get<double>();
                    value_str = oss.str();
                } else if (field_value.is_boolean()) {
                    value_str = field_value.get<bool>() ? "true" : "false";
                } else if (field_value.is_null()) {
                    value_str = "null";
                } else {
                    value_str = field_value.dump();
                }
                
                // Создаем IndexEntry и добавляем в B-дерево
                IndexEntry entry(value_str, id);
                btree_index->insert(entry);
            }
        }

        save(); // Сохраняем после вставки
        return "Документ успешно добавлен (ID: " + to_string(id) + ")";
    } catch (const exception& e) {
        return string("Ошибка вставки документа: ") + e.what();
    }
}

string NoSQLDatabase::find(const string& jsonCondition) {
    try {
        json condition = json::parse(jsonCondition);

        vector<json> results = findDocumentsInternal(condition);
        
        if (results.empty()) {
            return "Документы не найдены.";
        }
        
        return "Найдено " + to_string(results.size()) + " документов:\n" + json(results).dump(2);
        
    } catch (const exception& e) {
        return string("Ошибка поиска документов: ") + e.what();
    }
}

string NoSQLDatabase::remove(const string& jsonCondition) {
    try {
        json condition = json::parse(jsonCondition);
        vector<json> docs_to_remove = findDocumentsInternal(condition);
        size_t count = 0;

        for (const auto& doc_to_remove : docs_to_remove) {
            size_t id_to_remove = doc_to_remove["_id"];
            
            // Удаляем из B-дерева индексов
            auto indexes = indexManager.getAllIndexes();
            for (const auto& [field_name, btree_index] : indexes) {
                if (doc_to_remove.contains(field_name)) {
                    // Получаем значение поля как строку
                    string value_str;
                    const auto& field_value = doc_to_remove[field_name];
                    
                    if (field_value.is_string()) {
                        value_str = field_value.get<string>();
                    } else if (field_value.is_number_integer()) {
                        value_str = to_string(field_value.get<int>());
                    } else if (field_value.is_number_float()) {
                        ostringstream oss;
                        oss << fixed << setprecision(6) << field_value.get<double>();
                        value_str = oss.str();
                    } else if (field_value.is_boolean()) {
                        value_str = field_value.get<bool>() ? "true" : "false";
                    } else if (field_value.is_null()) {
                        value_str = "null";
                    } else {
                        value_str = field_value.dump();
                    }
                    
                    // Удаляем из B-дерева
                    btree_index->removeDocument(value_str, id_to_remove);
                }
            }
            
            // Удаляем из хешмапы
            if (documents.erase(id_to_remove) > 0) {
                count++;
            }
        }

        if (count > 0) {
            save(); // Сохранить после удаления
        }
        return "Удалено " + to_string(count) + " документов.";
    } catch (const exception& e) {
        return string("Ошибка удаления документов: ") + e.what();
    }
}

void NoSQLDatabase::save() {
    try {
        saveToDisk();
        indexManager.saveAllIndexes();
        cout << "[СУБД] База данных сохранена: " << documents.size() << " документов" << endl;
    } catch (const exception& e) {
        cerr << "Ошибка сохранения БД " << dbName << "/" << collectionName << ": " << e.what() << endl;
    }
}

void NoSQLDatabase::load() {
    try {
        loadFromDisk();
        indexManager.loadAllIndexes();
        cout << "[СУБД] База данных загружена: " << documents.size() << " документов" << endl;
    } catch (const exception& e) {
        cerr << "Ошибка загрузки БД " << dbName << "/" << collectionName << ": " << e.what() << endl;
    }
}