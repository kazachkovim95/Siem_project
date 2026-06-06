#include "siem.hpp"
#include <fstream>
#include <sstream>
#include <map>
#include <set>

void SiemEngine::loadLogs(const std::string& filePath) {
    if (filePath.find('\\') != std::string::npos) {
        throw SiemException("Invalid path: Use '/' as separator, no absolute paths allowed.");
    }

    std::ifstream file(filePath);
    if (!file.is_open()) {
        throw SiemException("Failed to open log file: " + filePath);
    }

    std::string line;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        
        std::stringstream ss(line);
        LogEntry entry;
        std::string portStr;

        if (!(ss >> entry.timestamp >> entry.ip >> portStr >> entry.status)) {
            throw SiemException("Parse error. Invalid log format: " + line);
        }

        try {
            entry.port = std::stoi(portStr);
        } catch (...) {
            throw SiemException("Parse error. Port is not a number: " + line);
        }

        logs.push_back(entry);
    }
}

std::vector<std::string> SiemEngine::detectDdos(size_t threshold) const {
    std::map<std::string, size_t> reqCounts;
    for (const auto& log : logs) reqCounts[log.ip]++;

    std::vector<std::string> suspects;
    for (const auto& [ip, count] : reqCounts) {
        if (count > threshold) suspects.push_back(ip);
    }
    return suspects;
}

std::vector<std::string> SiemEngine::detectBruteForce(size_t threshold) const {
    std::map<std::string, size_t> failedCounts;
    for (const auto& log : logs) {
        if (log.status == "FAILED") failedCounts[log.ip]++;
    }

    std::vector<std::string> suspects;
    for (const auto& [ip, count] : failedCounts) {
        if (count > threshold) suspects.push_back(ip);
    }
    return suspects;
}

std::vector<std::string> SiemEngine::detectPortScanning(size_t minPortsUnique) const {
    std::map<std::string, std::set<int>> ipPortsMap;
    for (const auto& log : logs) ipPortsMap[log.ip].insert(log.port);

    std::vector<std::string> suspects;
    for (const auto& [ip, ports] : ipPortsMap) {
        if (ports.size() > minPortsUnique) suspects.push_back(ip);
    }
    return suspects;
}

std::vector<std::string> SiemEngine::detectSuspiciousPortAccess(int criticalPort) const {
    std::set<std::string> suspectsSet;
    for (const auto& log : logs) {
        if (log.port == criticalPort) suspectsSet.insert(log.ip);
    }
    return std::vector<std::string>(suspectsSet.begin(), suspectsSet.end());
}
