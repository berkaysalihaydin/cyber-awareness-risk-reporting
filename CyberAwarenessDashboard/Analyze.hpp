//
//  Analyze.hpp
//  CyberAwarenessDashboard
//
//  Created by Berkay Salih Aydın on 29.03.2026.
//

#ifndef ANALYZE_HPP
#define ANALYZE_HPP

#include <string>
#include <vector>

struct LogEntry {
    std::string source;
    std::string eventType;
    std::string ip;
    std::string timestamp;
    std::string method;
    std::string path;
    std::string email;
    std::string userAgent;
    bool passwordSubmitted;
    bool credentialSubmitted;
    int score;
    std::string riskLevel;
    std::string rawLine;
};

class Analyze {
public:
    std::string analyzeText(const std::string& text);
    std::string analyzeFile(const std::string& path);
    std::string analyzeFiles(const std::string& phishingPath, const std::string& captivePortalPath);
    bool saveReport(const std::string& report, const std::string& outputPath);

private:
    int calculateScore(const std::string& text);
    int calculateEntryScore(const LogEntry& entry);
    LogEntry parseLine(const std::string& line, const std::string& source);
    std::string extractBetween(const std::string& text, const std::string& start, const std::string& end);
    std::string extractField(const std::string& text, const std::string& key);
    std::vector<LogEntry> readEntries(const std::string& path, const std::string& source);
    std::string buildReport(const std::vector<LogEntry>& entries);
    std::string riskLevelForScore(int score);
    std::string sanitizeRawLine(const std::string& rawLine);
};

#endif
