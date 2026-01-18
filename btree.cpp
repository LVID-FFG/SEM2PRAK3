#include "btree.h"
#include <iostream>
#include <algorithm>
#include <fstream>
#include <filesystem>
#include <queue>
#include <thread>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <mutex>
#include <atomic>
using namespace std;

BTreeNode::BTreeNode(bool leaf, int t) : is_leaf(leaf), degree(t) {}

bool BTreeIndex::compareKeys(const string& a, const string& b) {
    bool a_is_num = false, b_is_num = false;
    double num_a = 0.0, num_b = 0.0;
    
    try {
        num_a = stod(a);
        a_is_num = true;
    } catch (...) {
        a_is_num = false;
    }
    
    try {
        num_b = stod(b);
        b_is_num = true;
    } catch (...) {
        b_is_num = false;
    }
    
    if (a_is_num && b_is_num) {
        return num_a < num_b;
    }
    
    return a < b;
}

bool BTreeIndex::keysEqual(const string& a, const string& b) {
    return a == b;
}

string BTreeIndex::normalizeKey(const string& key) {
    try {
        double num = stod(key);
        
        ostringstream oss;
        
        if (fabs(num - floor(num)) < 1e-12) {
            oss << static_cast<long long>(num);
        } else {
            oss << fixed << setprecision(12) << num;
        }
        
        return oss.str();
    } catch (...) {
        return key;
    }
}

int BTreeNode::findKey(const string& key) {
    
    int idx = 0;
    while (idx < entries.size() && BTreeIndex::compareKeys(entries[idx].getKey(), key)) {
        idx++;
    }
    return idx;
}

int BTreeNode::findKeyExact(const string& key) {
    
    for (int i = 0; i < entries.size(); i++) {
        if (BTreeIndex::keysEqual(entries[i].getKey(), key)) {
            return i;
        }
    }
    return -1;
}

bool BTreeNode::isKeyPresent(const string& key) {
    return findKeyExact(key) != -1;
}

bool BTreeNode::isDocumentInKey(const string& key, size_t document_id) {
    int idx = findKeyExact(key);
    if (idx == -1) return false;
    
    const auto& doc_ids = entries[idx].getDocumentIds();
    return find(doc_ids.begin(), doc_ids.end(), document_id) != doc_ids.end();
}

void BTreeNode::insertNonFull(const IndexEntry& entry) {
    
    int i = findKey(entry.getKey());
    
    if (is_leaf) {
        bool key_exists = false;
        int existing_idx = -1;
        
        for (int j = 0; j < entries.size(); j++) {
            if (BTreeIndex::keysEqual(entries[j].getKey(), entry.getKey())) {
                key_exists = true;
                existing_idx = j;
                break;
            }
        }
        
        if (key_exists) {
            for (size_t doc_id : entry.getDocumentIds()) {
                entries[existing_idx].addDocument(doc_id);
            }
        } else {
            entries.insert(entries.begin() + i, entry);
        }
    } else {
        if (children[i]->getEntries().size() == (2 * degree - 1)) {
            splitChild(i, children[i]);
            
            if (BTreeIndex::compareKeys(entries[i].getKey(), entry.getKey())) {
                i++;
            }
        }
        children[i]->insertNonFull(entry);
    }
}

void BTreeNode::splitChild(int i, shared_ptr<BTreeNode> child) {
    auto new_child = make_shared<BTreeNode>(child->is_leaf, degree);
    
    new_child->getMutableEntries().assign(
        child->getEntries().begin() + degree, 
        child->getEntries().end()
    );
    
    if (!child->is_leaf) {
        new_child->getMutableChildren().assign(
            child->getChildren().begin() + degree, 
            child->getChildren().end()
        );
    }
    
    IndexEntry middle_entry = child->getEntries()[degree - 1];
    
    child->getMutableEntries().resize(degree - 1);
    if (!child->is_leaf) {
        child->getMutableChildren().resize(degree);
    }
    
    entries.insert(entries.begin() + i, middle_entry);
    children.insert(children.begin() + i + 1, new_child);
}

vector<size_t> BTreeNode::search(const string& key) {
    
    int i = findKey(key);
    
    if (i < entries.size() && BTreeIndex::keysEqual(entries[i].getKey(), key)) {
        return entries[i].getDocumentIds();
    }
    
    if (is_leaf) {
        return {};
    }
    
    return children[i]->search(key);
}

void BTreeNode::rangeSearch(const string& min_key, const string& max_key, vector<size_t>& results) {
    
    int i = 0;
    
    while (i < entries.size() && BTreeIndex::compareKeys(entries[i].getKey(), min_key)) {
        i++;
    }
    
    while (i < entries.size() && (BTreeIndex::compareKeys(entries[i].getKey(), max_key) || 
           BTreeIndex::keysEqual(entries[i].getKey(), max_key))) {
        if (!BTreeIndex::compareKeys(entries[i].getKey(), max_key) && 
            !BTreeIndex::keysEqual(entries[i].getKey(), max_key)) {
            break;
        }
        const auto& doc_ids = entries[i].getDocumentIds();
        results.insert(results.end(), doc_ids.begin(), doc_ids.end());
        i++;
    }

    if (!is_leaf) {
        for (int j = 0; j <= entries.size(); j++) {
            bool should_search = false;
            
            if (j == 0) {
                should_search = true;
            } else if (j == entries.size()) {
                should_search = BTreeIndex::compareKeys(entries[j-1].getKey(), max_key);
            } else {
                bool left_ok = BTreeIndex::compareKeys(entries[j-1].getKey(), max_key);
                bool right_ok = BTreeIndex::compareKeys(min_key, entries[j].getKey()) || 
                               BTreeIndex::keysEqual(min_key, entries[j].getKey());
                should_search = left_ok && right_ok;
            }
            
            if (should_search) {
                children[j]->rangeSearch(min_key, max_key, results);
            }
        }
    }
}

void BTreeNode::multipleSearch(const vector<string>& keys, vector<size_t>& results) {
    
    for (const auto& key : keys) {
        auto found = search(key);
        results.insert(results.end(), found.begin(), found.end());
    }
}

void BTreeNode::removeEmptyKeys() {
    
    auto it = entries.begin();
    while (it != entries.end()) {
        if (it->isEmpty()) {
            it = entries.erase(it);
        } else {
            ++it;
        }
    }
    
    if (!is_leaf) {
        for (auto& child : children) {
            if (child) {
                child->removeEmptyKeys();
            }
        }
    }
}

bool BTreeNode::remove(const string& key, size_t document_id) {
    
    int idx = findKeyExact(key);
    
    if (idx != -1) {
        IndexEntry& entry = entries[idx];
        bool result = entry.removeDocument(document_id);
        
        if (entry.isEmpty()) {
            entries.erase(entries.begin() + idx);
        }
        
        return result;
    }
    
    if (is_leaf) {
        return false;
    }
    
    int child_idx = findKey(key);
    bool is_last_child = (child_idx == entries.size());
    
    if (children[child_idx]->getEntries().size() < degree) {
        fill(child_idx);
        
        if (is_last_child && child_idx > entries.size()) {
            child_idx--;
        }
    }
    
    return children[child_idx]->remove(key, document_id);
}

bool BTreeNode::removeKey(const string& key) {
    
    int idx = findKeyExact(key);
    
    if (idx != -1 && is_leaf) {
        removeFromLeaf(idx);
        return true;
    }
    
    if (idx != -1 && !is_leaf) {
        removeFromNonLeaf(idx);
        return true;
    }
    
    if (is_leaf) {
        return false;
    }
    
    int child_idx = findKey(key);
    bool is_last_child = (child_idx == entries.size());
    
    if (children[child_idx]->getEntries().size() < degree) {
        fill(child_idx);
    }
    
    if (is_last_child && child_idx > entries.size()) {
        child_idx--;
    }
    
    return children[child_idx]->removeKey(key);
}

void BTreeNode::removeFromLeaf(int idx) {
    entries.erase(entries.begin() + idx);
}

void BTreeNode::removeFromNonLeaf(int idx) {
    string key = entries[idx].getKey();
    
    if (children[idx]->getEntries().size() >= degree) {
        IndexEntry predecessor = getPredecessor(idx);
        entries[idx] = predecessor;
        children[idx]->removeKey(predecessor.getKey());
    }
    else if (children[idx + 1]->getEntries().size() >= degree) {
        IndexEntry successor = getSuccessor(idx);
        entries[idx] = successor;
        children[idx + 1]->removeKey(successor.getKey());
    }
    else {
        merge(idx);
        children[idx]->removeKey(key);
    }
}

IndexEntry BTreeNode::getPredecessor(int idx) {
    shared_ptr<BTreeNode> cur = children[idx];
    
    while (!cur->is_leaf) {
        cur = cur->children[cur->getEntries().size()];
    }
    
    return cur->getEntries().back();
}

IndexEntry BTreeNode::getSuccessor(int idx) {
    shared_ptr<BTreeNode> cur = children[idx + 1];
    
    while (!cur->is_leaf) {
        cur = cur->children[0];
    }
    
    return cur->getEntries()[0];
}

void BTreeNode::fill(int idx) {
    if (idx != 0 && children[idx - 1]->getEntries().size() >= degree) {
        borrowFromPrev(idx);
    }
    else if (idx != entries.size() && children[idx + 1]->getEntries().size() >= degree) {
        borrowFromNext(idx);
    }
    else {
        if (idx != entries.size()) {
            merge(idx);
        } else {
            merge(idx - 1);
        }
    }
}

void BTreeNode::borrowFromPrev(int idx) {
    shared_ptr<BTreeNode> child = children[idx];
    shared_ptr<BTreeNode> sibling = children[idx - 1];
    
    child->getMutableEntries().insert(
        child->getMutableEntries().begin(), 
        entries[idx - 1]
    );
    
    if (!child->is_leaf) {
        child->getMutableChildren().insert(
            child->getMutableChildren().begin(),
            sibling->getChildren().back()
        );
        sibling->getMutableChildren().pop_back();
    }
    
    entries[idx - 1] = sibling->getEntries().back();
    sibling->getMutableEntries().pop_back();
}

void BTreeNode::borrowFromNext(int idx) {
    shared_ptr<BTreeNode> child = children[idx];
    shared_ptr<BTreeNode> sibling = children[idx + 1];
    
    child->getMutableEntries().push_back(entries[idx]);
    
    if (!child->is_leaf) {
        child->getMutableChildren().push_back(
            sibling->getChildren().front()
        );
        sibling->getMutableChildren().erase(
            sibling->getMutableChildren().begin()
        );
    }
    
    entries[idx] = sibling->getEntries().front();
    sibling->getMutableEntries().erase(
        sibling->getMutableEntries().begin()
    );
}

void BTreeNode::merge(int idx) {
    shared_ptr<BTreeNode> child = children[idx];
    shared_ptr<BTreeNode> sibling = children[idx + 1];
    
    child->getMutableEntries().push_back(entries[idx]);
    
    for (size_t i = 0; i < sibling->getEntries().size(); i++) {
        child->getMutableEntries().push_back(sibling->getEntries()[i]);
    }
    
    if (!child->is_leaf) {
        for (size_t i = 0; i <= sibling->getEntries().size(); i++) {
            child->getMutableChildren().push_back(sibling->getChildren()[i]);
        }
    }
    
    entries.erase(entries.begin() + idx);
    children.erase(children.begin() + idx + 1);
}

BTreeIndex::BTreeIndex(int t, const string& field) : degree(t), field_name(field) {
    root = make_shared<BTreeNode>(true, degree);
}

void BTreeIndex::insert(const IndexEntry& entry) {
    
    string normalized_key = normalizeKey(entry.getKey());
    
    IndexEntry normalized_entry(normalized_key, 0);
    normalized_entry.setDocumentIds(entry.getDocumentIds());
    
    if (root->getEntries().size() == (2 * degree - 1)) {
        auto new_root = make_shared<BTreeNode>(false, degree);
        
        new_root->getMutableChildren().push_back(root);
        new_root->splitChild(0, root);
        
        int i = 0;
        if (compareKeys(new_root->getEntries()[0].getKey(), normalized_entry.getKey())) {
            i++;
        }
        new_root->getMutableChildren()[i]->insertNonFull(normalized_entry);
        
        root = new_root;
    } else {
        root->insertNonFull(normalized_entry);
    }
}

bool BTreeIndex::removeDocument(const string& key, size_t document_id) {
    
    if (!root) return false;
    
    string normalized_key = normalizeKey(key);
    
    bool result = root->remove(normalized_key, document_id);
    
    if (result) {
        cleanEmptyKeys();
    }
    
    if (root && root->getEntries().empty()) {
        if (root->getIsLeaf()) {
            root = nullptr;
        } else {
            root = root->getChildren()[0];
        }
    }
    
    return result;
}

bool BTreeIndex::removeKey(const string& key) {
    
    if (!root) return false;
    
    string normalized_key = normalizeKey(key);
    bool result = root->removeKey(normalized_key);
    
    if (root && root->getEntries().empty()) {
        if (root->getIsLeaf()) {
            root = nullptr;
        } else {
            root = root->getChildren()[0];
        }
    }
    
    return result;
}

void BTreeIndex::cleanEmptyKeys(shared_ptr<BTreeNode> node) {
    if (!node) return;
    
    if (!node->getIsLeaf()) {
        for (auto& child : node->getMutableChildren()) {
            cleanEmptyKeys(child);
        }
    }
    
    vector<string> empty_keys;
    for (const auto& entry : node->getEntries()) {
        if (entry.isEmpty()) {
            empty_keys.push_back(entry.getKey());
        }
    }
    
    for (const auto& key : empty_keys) {
        int idx = node->findKeyExact(key);
        if (idx != -1) {
            node->getMutableEntries().erase(
                node->getMutableEntries().begin() + idx
            );
        }
    }
}

void BTreeIndex::cleanEmptyKeys() {
    
    if (!root) return;
    
    root->removeEmptyKeys();
    
    if (root->getEntries().empty()) {
        if (root->getIsLeaf()) {
            root = nullptr;
        } else {
            root = root->getChildren()[0];
        }
    }
}

vector<size_t> BTreeIndex::search(const string& key) {
    
    if (!root) return {};
    
    string normalized_key = normalizeKey(key);
    return root->search(normalized_key);
}

vector<size_t> BTreeIndex::rangeSearch(const string& min_key, const string& max_key) {
    
    vector<size_t> results;
    
    if (!root) return results;
    
    string actual_min = min_key;
    string actual_max = max_key;
    
    if (min_key == "!") {
        actual_min = "-999999999999999999999.0";
    } else {
        actual_min = normalizeKey(min_key);
    }
    
    if (max_key == "~") {
        actual_max = "999999999999999999999.0";
    } else {
        actual_max = normalizeKey(max_key);
    }
    
    root->rangeSearch(actual_min, actual_max, results);
    return results;
}

vector<size_t> BTreeIndex::multipleSearch(const vector<string>& keys) {
    
    vector<size_t> results;
    if (!root) return results;
    
    vector<string> normalized_keys;
    for (const auto& key : keys) {
        normalized_keys.push_back(normalizeKey(key));
    }
    
    root->multipleSearch(normalized_keys, results);
    return results;
}

bool BTreeIndex::saveToFile(const string& filename) {
    
    try {
        cleanEmptyKeys();
        
        ofstream file(filename);
        json index_json;
        index_json["degree"] = degree;
        index_json["field_name"] = field_name;
        if (root) {
            index_json["root"] = root->toJson();
        } else {
            index_json["root"] = json::object();
        }
        file << index_json.dump(2);
        return true;
    } catch (...) {
        return false;
    }
}

bool BTreeIndex::loadFromFile(const string& filename) {
    
    try {
        ifstream file(filename);
        if (!file.is_open()) {
            return false;
        }
        
        json index_json;
        file >> index_json;
        
        degree = index_json["degree"];
        field_name = index_json["field_name"];
        
        if (!index_json["root"].is_null() && !index_json["root"].empty()) {
            root = BTreeNode::fromJson(index_json["root"], degree);
        } else {
            root = make_shared<BTreeNode>(true, degree);
        }
        
        return true;
    } catch (...) {
        return false;
    }
}

json BTreeNode::toJson() const {
    
    json j;
    j["is_leaf"] = is_leaf;
    
    json entries_json = json::array();
    for (const auto& entry : entries) {
        if (entry.isEmpty()) {
            continue;
        }
        json entry_json;
        entry_json["key"] = entry.getKey();
        entry_json["document_ids"] = entry.getDocumentIds();
        entries_json.push_back(entry_json);
    }
    j["entries"] = entries_json;
    
    if (!is_leaf) {
        json children_json = json::array();
        for (const auto& child : children) {
            children_json.push_back(child->toJson());
        }
        j["children"] = children_json;
    }
    
    return j;
}

shared_ptr<BTreeNode> BTreeNode::fromJson(const json& j, int degree) {
    auto node = make_shared<BTreeNode>(j["is_leaf"], degree);
    
    if (j.contains("entries")) {
        for (const auto& entry_json : j["entries"]) {
            IndexEntry entry(entry_json["key"], 0);
            entry.setDocumentIds(entry_json["document_ids"].get<vector<size_t>>());
            if (!entry.isEmpty()) {
                node->getMutableEntries().push_back(entry);
            }
        }
    }
    
    if (!node->is_leaf && j.contains("children")) {
        for (const auto& child_json : j["children"]) {
            node->getMutableChildren().push_back(fromJson(child_json, degree));
        }
    }
    
    return node;
}

IndexManager::IndexManager(const string& db_name) : db_name(db_name) {}

bool IndexManager::createIndex(const string& field_name, int degree) {
    
    if (hasIndex(field_name)) {
        return false;
    }
    
    auto index = make_shared<BTreeIndex>(degree, field_name);
    indexes[field_name] = index;
    return true;
}

bool IndexManager::removeFromIndex(const string& field_name, const string& key, size_t document_id) {
    
    if (!hasIndex(field_name)) {
        return false;
    }
    
    auto index = indexes[field_name];
    bool result = index->removeDocument(key, document_id);
    
    return result;
}

vector<size_t> IndexManager::findWithIndex(const string& field_name, const string& value){
    
    if (!hasIndex(field_name)) {
        return {};
    }
    return indexes[field_name]->search(value);
}

vector<size_t> IndexManager::findRangeWithIndex(const string& field_name,
                                                   const string& min_val, const string& max_val){
    
    if (!hasIndex(field_name)) {
        return {};
    }
    return indexes[field_name]->rangeSearch(min_val, max_val);
}

vector<size_t> IndexManager::findMultipleWithIndex(const string& field_name, const vector<string>& values){
    
    if (!hasIndex(field_name)) {
        return {};
    }
    return indexes[field_name]->multipleSearch(values);
}

bool IndexManager::hasIndex(const string& field_name) const {
    
    return indexes.find(field_name) != indexes.end();
}

void IndexManager::saveAllIndexes() {
    
    system(("mkdir -p " + db_name).c_str());
    
    for (const auto& [field_name, index] : indexes) {
        string filename = db_name + "/index_" + field_name + ".json";
        index->saveToFile(filename);
    }
}

void IndexManager::loadAllIndexes() {
    
    namespace fs = std::filesystem;
    
    if (!fs::exists(db_name)) {
        return;
    }
    
    for (const auto& entry : fs::directory_iterator(db_name)) {
        if (entry.is_regular_file()) {
            string filename = entry.path().filename().string();
            if (filename.find("index_") == 0 && filename.find(".json") != string::npos) {
                string field_name = filename.substr(6, filename.length() - 11);
                
                auto index = make_shared<BTreeIndex>(3, field_name);
                if (index->loadFromFile(entry.path().string())) {
                    indexes[field_name] = index;
                }
            }
        }
    }
}

shared_ptr<BTreeIndex> IndexManager::getIndex(const string& field_name) {
    
    auto it = indexes.find(field_name);
    return (it != indexes.end()) ? it->second : nullptr;
}

unordered_map<string, shared_ptr<BTreeIndex>> IndexManager::getAllIndexes() const {
    
    return indexes;
}