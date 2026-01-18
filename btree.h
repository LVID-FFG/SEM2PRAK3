#pragma once

#include <vector>
#include <string>
#include <memory>
#include <unordered_map>
#include <mutex>
#include "json.hpp"

using json = nlohmann::json;
using namespace std;

struct IndexEntry {
private:
    string key;
    vector<size_t> document_ids;
    
public:
    IndexEntry() : key("") {}
    
    IndexEntry(const string& k, size_t doc_id) : key(k) {
        document_ids.push_back(doc_id);
    }
    
    // Удаляем конструктор копирования и оператор присваивания
    IndexEntry(const IndexEntry& other) {
        key = other.key;
        document_ids = other.document_ids;
    }
    
    IndexEntry& operator=(const IndexEntry& other) {
        if (this != &other) {
            key = other.key;
            document_ids = other.document_ids;
        }
        return *this;
    }
    
    string getKey() const { 
        return key; 
    }
    
    vector<size_t> getDocumentIds() const { 
        return document_ids; 
    }
    
    void addDocument(size_t doc_id) {
        document_ids.push_back(doc_id);
    }
    
    bool removeDocument(size_t doc_id) {
        auto it = find(document_ids.begin(), document_ids.end(), doc_id);
        if (it != document_ids.end()) {
            document_ids.erase(it);
            return true;
        }
        return false;
    }
    
    void setKey(const string& k) { 
        
        key = k; 
    }
    
    void setDocumentIds(const vector<size_t>& ids) { 
        
        document_ids = ids; 
    }
    
    bool isEmpty() const { 
        
        return document_ids.empty(); 
    }
};

class BTreeNode {
private:
    int degree;
    bool is_leaf;
    vector<IndexEntry> entries;
    vector<shared_ptr<BTreeNode>> children;
    
    void removeFromLeaf(int idx);
    void removeFromNonLeaf(int idx);
    IndexEntry getPredecessor(int idx);
    IndexEntry getSuccessor(int idx);
    void fill(int idx);
    void borrowFromPrev(int idx);
    void borrowFromNext(int idx);
    void merge(int idx);

public:
    BTreeNode(bool leaf = true, int t = 3);
    
    bool getIsLeaf() const { 
        
        return is_leaf; 
    }
    
    vector<IndexEntry> getEntries() const { 
        
        return entries; 
    }
    
    vector<shared_ptr<BTreeNode>> getChildren() const { 
        
        return children; 
    }
    
    int getDegree() const { 
        
        return degree; 
    }
    
    void setIsLeaf(bool leaf) { 
        
        is_leaf = leaf; 
    }
    
    void setEntries(const vector<IndexEntry>& e) { 
        
        entries = e; 
    }
    
    void setChildren(const vector<shared_ptr<BTreeNode>>& c) { 
        
        children = c; 
    }
    
    int findKey(const string& key);
    void insertNonFull(const IndexEntry& entry);
    void splitChild(int i, shared_ptr<BTreeNode> child);
    
    vector<size_t> search(const string& key);
    void rangeSearch(const string& min_key, const string& max_key, vector<size_t>& results);
    void multipleSearch(const vector<string>& keys, vector<size_t>& results);
    
    bool remove(const string& key, size_t document_id);
    bool removeKey(const string& key);
    
    int findKeyExact(const string& key);
    bool isKeyPresent(const string& key);
    bool isDocumentInKey(const string& key, size_t document_id);

    void removeEmptyKeys();
    
    json toJson() const;
    static shared_ptr<BTreeNode> fromJson(const json& j, int degree);
    
    // Методы для изменения данных (для внутреннего использования)
    vector<IndexEntry>& getMutableEntries() { 
        return entries; 
    }
    
    vector<shared_ptr<BTreeNode>>& getMutableChildren() { 
        return children; 
    }
};

class BTreeIndex {
private:
    shared_ptr<BTreeNode> root;
    int degree;
    string field_name;
    
    void cleanEmptyKeys(shared_ptr<BTreeNode> node);

public:
    BTreeIndex(int t, const string& field);
    
    shared_ptr<BTreeNode> getRoot() const { 
        
        return root; 
    }
    
    int getDegree() const { 
        
        return degree; 
    }
    
    string getFieldName() const { 
        
        return field_name; 
    }
    
    void setRoot(shared_ptr<BTreeNode> r) { 
        
        root = r; 
    }
    
    static bool compareKeys(const string& a, const string& b);
    static bool keysEqual(const string& a, const string& b);
    static string normalizeKey(const string& key);
    
    void insert(const IndexEntry& entry);
    bool removeDocument(const string& key, size_t document_id);
    bool removeKey(const string& key);
    vector<size_t> search(const string& key);
    vector<size_t> rangeSearch(const string& min_key, const string& max_key);
    vector<size_t> multipleSearch(const vector<string>& keys);
    void cleanEmptyKeys();
    
    bool saveToFile(const string& filename);
    bool loadFromFile(const string& filename);
};

class IndexManager {
private:
    string db_name;
    unordered_map<string, shared_ptr<BTreeIndex>> indexes;
public:
    IndexManager(const string& db_name);
    
    string getDbName() const { 
        
        return db_name; 
    }
    
    unordered_map<string, shared_ptr<BTreeIndex>> getIndexes() const { 
        
        return indexes; 
    }
    
    bool createIndex(const string& field_name, int degree = 20);
    bool removeFromIndex(const string& field_name, const string& key, size_t document_id);
    vector<size_t> findWithIndex(const string& field_name, const string& value);
    vector<size_t> findRangeWithIndex(const string& field_name, const string& min_val, const string& max_val);
    vector<size_t> findMultipleWithIndex(const string& field_name, const vector<string>& values);
    bool hasIndex(const string& field_name) const;
    void saveAllIndexes();
    void loadAllIndexes();
    shared_ptr<BTreeIndex> getIndex(const string& field_name);
    unordered_map<string, shared_ptr<BTreeIndex>> getAllIndexes() const;
};