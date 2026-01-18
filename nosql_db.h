#pragma once

#include <vector>
#include <memory>
#include <unordered_map>
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <functional>
#include "json.hpp"
#include "btree.h"

using json = nlohmann::json;
using namespace std;
class NoSQLDatabase {
private:
    string dbName;
    string collectionName;
    string filePath; // Путь к файлу коллекции
    vector<json> documents;
    size_t nextId; // Следующий ID для документа
    IndexManager indexManager;

    // Генерация ID для нового документа
    size_t generateId();

    // Сохранить все документы в файл
    void saveToDisk();

    // Загрузить все документы из файла
    void loadFromDisk();

    // Проверить, удовлетворяет ли документ условию
    bool matchesCondition(const json& doc, const json& condition) const;

    // Найти документы по условию (без использования индекса)
    vector<json> findDocumentsInternal(const json& condition) const;

public:
    NoSQLDatabase(const string& name, const string& coll_name = "default");
    ~NoSQLDatabase();

    // Основные операции
    string createIndex(const string& field_name, int degree = 3);
    string insert(const string& jsonStr);
    string find(const string& jsonCondition);
    string remove(const string& jsonCondition);

    void save();
    void load();
};