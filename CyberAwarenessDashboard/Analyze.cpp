//
//  Analyze.cpp
//  CyberAwarenessDashboard
//
//  Created by Berkay Salih Aydın on 29.03.2026.
//

#include "Analyze.hpp"
#include <fstream>
#include <sstream>
#include <map>
#include <set>
#include <iomanip>

int Analyze::calculateScore(const std::string& text) {
    int score = 0;

    if (text.find("POST /login") != std::string::npos)
        score += 40;

    if (text.find("password=") != std::string::npos)
        score += 40;

    if (text.find("email=") != std::string::npos)
        score += 20;

    if (text.find("username=") != std::string::npos)
        score += 20;

    return score;
}

std::string Analyze::riskLevelForScore(int score) {
    if (score >= 70)
        return "YUKSEK RISK";
    if (score >= 40)
        return "ORTA RISK";
    return "DUSUK RISK";
}

int Analyze::calculateEntryScore(const LogEntry& entry) {
    int score = 0;

    if (entry.eventType == "PHISHING_CREDENTIAL_SUBMITTED") {
        score = 100;
    } else if (entry.eventType == "PHISHING_LINK_OPENED") {
        score = 45;
    } else if (entry.eventType == "CAPTIVE_PORTAL_PASSWORD_SUBMITTED") {
        score = 90;
    } else if (entry.eventType == "CAPTIVE_PORTAL_VISITED") {
        score = 50;
    }

    return score;
}

std::string Analyze::extractBetween(const std::string& text, const std::string& start, const std::string& end) {
    size_t startPos = text.find(start);
    if (startPos == std::string::npos) return "";

    startPos += start.length();
    size_t endPos = text.find(end, startPos);
    if (endPos == std::string::npos) return "";

    return text.substr(startPos, endPos - startPos);
}

std::string Analyze::extractField(const std::string& text, const std::string& key) {
    size_t pos = text.find(key);
    if (pos == std::string::npos) return "";

    pos += key.length();
    size_t endPos = text.find(' ', pos);

    if (endPos == std::string::npos)
        return text.substr(pos);

    return text.substr(pos, endPos - pos);
}

std::string Analyze::sanitizeRawLine(const std::string& rawLine) {
    std::string sanitized = rawLine;
    const std::string key = "password=";
    size_t pos = sanitized.find(key);

    while (pos != std::string::npos) {
        size_t valueStart = pos + key.length();
        size_t valueEnd = sanitized.find(' ', valueStart);
        if (valueEnd == std::string::npos)
            valueEnd = sanitized.length();

        sanitized.replace(valueStart, valueEnd - valueStart, "[MASKED]");
        pos = sanitized.find(key, valueStart + 8);
    }

    return sanitized;
}

LogEntry Analyze::parseLine(const std::string& line, const std::string& source) {
    LogEntry entry;
    entry.rawLine = line;
    entry.source = source;
    entry.passwordSubmitted = false;
    entry.credentialSubmitted = false;
    entry.score = 0;

    if (source == "CAPTIVE_PORTAL") {
        entry.timestamp = extractBetween(line, "[", "]");
        entry.ip = extractField(line, "IP=");
        size_t userAgentPos = line.find("USER_AGENT=");
        if (userAgentPos != std::string::npos)
            entry.userAgent = line.substr(userAgentPos + std::string("USER_AGENT=").length());
        entry.passwordSubmitted = (extractField(line, "PASSWORD_SUBMITTED=") == "YES");
        entry.credentialSubmitted = entry.passwordSubmitted;
        entry.eventType = entry.passwordSubmitted ? "CAPTIVE_PORTAL_PASSWORD_SUBMITTED" : "CAPTIVE_PORTAL_VISITED";
        entry.score = calculateEntryScore(entry);
        entry.riskLevel = riskLevelForScore(entry.score);
        return entry;
    }

    std::istringstream iss(line);
    iss >> entry.ip;

    entry.timestamp = extractBetween(line, "[", "]");
    entry.email = extractField(line, "email=");
    entry.passwordSubmitted = !extractField(line, "password=").empty();
    entry.credentialSubmitted = !entry.email.empty() || entry.passwordSubmitted;

    std::string request = extractBetween(line, "\"", "\"");
    if (!request.empty()) {
        std::istringstream reqStream(request);
        reqStream >> entry.method >> entry.path;
    }

    size_t firstQuoteEnd = line.find("\"");
    if (firstQuoteEnd != std::string::npos) {
        firstQuoteEnd = line.find("\"", firstQuoteEnd + 1);
        if (firstQuoteEnd != std::string::npos)
            entry.userAgent = extractBetween(line.substr(firstQuoteEnd + 1), "\"", "\"");
    }

    if (entry.credentialSubmitted)
        entry.eventType = "PHISHING_CREDENTIAL_SUBMITTED";
    else if (!entry.path.empty())
        entry.eventType = "PHISHING_LINK_OPENED";
    else
        entry.eventType = "UNKNOWN";

    entry.score = calculateEntryScore(entry);
    if (entry.score == 0)
        entry.score = calculateScore(line);
    entry.riskLevel = riskLevelForScore(entry.score);

    return entry;
}

std::string Analyze::analyzeText(const std::string& text) {
    if (text.empty())
        return "VERI YOK";

    int score = calculateScore(text);

    if (score >= 70) return "YUKSEK RISK";
    if (score >= 40) return "ORTA RISK";
    return "DUSUK RISK";
}

std::vector<LogEntry> Analyze::readEntries(const std::string& path, const std::string& source) {
    std::vector<LogEntry> entries;
    std::ifstream file(path);
    if (!file.is_open())
        return entries;

    std::string line;

    while (std::getline(file, line)) {
        if (line.empty()) continue;
        entries.push_back(parseLine(line, source));
    }

    return entries;
}

std::string Analyze::analyzeFile(const std::string& path) {
    std::vector<LogEntry> entries = readEntries(path, "PHISHING");
    if (entries.empty()) {
        return "Log dosyasi acilamadi veya dosyada analiz edilecek kayit bulunamadi.";
    }

    return buildReport(entries);
}

std::string Analyze::analyzeFiles(const std::string& phishingPath, const std::string& captivePortalPath) {
    std::vector<LogEntry> entries = readEntries(phishingPath, "PHISHING");
    std::vector<LogEntry> captiveEntries = readEntries(captivePortalPath, "CAPTIVE_PORTAL");
    entries.insert(entries.end(), captiveEntries.begin(), captiveEntries.end());

    if (entries.empty()) {
        return "Analiz edilecek phishing veya captive portal log kaydi bulunamadi.";
    }

    return buildReport(entries);
}

std::string Analyze::buildReport(const std::vector<LogEntry>& entries) {
    int total = 0;
    int highRisk = 0;
    int mediumRisk = 0;
    int lowRisk = 0;
    int totalScore = 0;
    int phishingOpened = 0;
    int phishingCredentialSubmitted = 0;
    int captiveVisited = 0;
    int captivePasswordSubmitted = 0;

    std::map<std::string, int> ipCount;
    std::map<std::string, int> emailCount;
    std::map<std::string, int> ipRiskScore;
    std::map<std::string, int> ipPhishingLinkCount;
    std::map<std::string, int> ipPhishingCredentialCount;
    std::map<std::string, int> ipCaptiveVisitCount;
    std::map<std::string, int> ipCaptivePasswordCount;
    std::map<std::string, std::set<std::string> > ipEmails;
    std::map<std::string, std::set<std::string> > ipEvents;
    std::set<std::string> highRiskIps;
    std::set<std::string> credentialIps;
    std::set<std::string> captivePasswordIps;

    std::stringstream detailStream;

    for (const auto& entry : entries) {
        total++;
        totalScore += entry.score;

        if (entry.riskLevel == "YUKSEK RISK")
            highRisk++;
        else if (entry.riskLevel == "ORTA RISK")
            mediumRisk++;
        else
            lowRisk++;

        if (!entry.ip.empty())
            ipCount[entry.ip]++;

        if (!entry.email.empty())
            emailCount[entry.email]++;

        if (!entry.ip.empty()) {
            ipRiskScore[entry.ip] += entry.score;
            ipEvents[entry.ip].insert(entry.eventType);
            if (!entry.email.empty())
                ipEmails[entry.ip].insert(entry.email);
            if (entry.riskLevel == "YUKSEK RISK")
                highRiskIps.insert(entry.ip);
        }

        if (entry.eventType == "PHISHING_LINK_OPENED") {
            phishingOpened++;
            if (!entry.ip.empty())
                ipPhishingLinkCount[entry.ip]++;
        } else if (entry.eventType == "PHISHING_CREDENTIAL_SUBMITTED") {
            phishingCredentialSubmitted++;
            if (!entry.ip.empty()) {
                ipPhishingCredentialCount[entry.ip]++;
                credentialIps.insert(entry.ip);
            }
        } else if (entry.eventType == "CAPTIVE_PORTAL_VISITED") {
            captiveVisited++;
            if (!entry.ip.empty())
                ipCaptiveVisitCount[entry.ip]++;
        } else if (entry.eventType == "CAPTIVE_PORTAL_PASSWORD_SUBMITTED") {
            captivePasswordSubmitted++;
            if (!entry.ip.empty()) {
                ipCaptivePasswordCount[entry.ip]++;
                captivePasswordIps.insert(entry.ip);
            }
        }

        detailStream << "Kayit " << total << "\n";
        detailStream << "Senaryo        : " << (entry.source == "CAPTIVE_PORTAL" ? "Captive Portal" : "Phishing") << "\n";
        detailStream << "Olay Turu      : " << entry.eventType << "\n";
        detailStream << "IP Adresi      : " << entry.ip << "\n";
        detailStream << "Zaman          : " << entry.timestamp << "\n";
        detailStream << "Islem          : " << (entry.method.empty() ? "YOK" : entry.method) << " " << (entry.path.empty() ? "" : entry.path) << "\n";
        detailStream << "E-posta        : " << (entry.email.empty() ? "YOK" : entry.email) << "\n";
        detailStream << "Parola Girildi : " << (entry.passwordSubmitted ? "EVET (deger raporda saklanmadi)" : "HAYIR") << "\n";
        detailStream << "Tarayici       : " << (entry.userAgent.empty() ? "YOK" : entry.userAgent) << "\n";
        detailStream << "Risk Skoru     : " << entry.score << "\n";
        detailStream << "Risk Seviyesi  : " << entry.riskLevel << "\n";
        detailStream << "Yorum          : ";

        if (entry.eventType == "PHISHING_CREDENTIAL_SUBMITTED") {
            detailStream << "Phishing sayfasinda kimlik bilgisi girisi tespit edildi. Kullanici hedefli egitime alinmali.\n";
        } else if (entry.eventType == "CAPTIVE_PORTAL_PASSWORD_SUBMITTED") {
            detailStream << "Captive portal ekraninda parola girisi tespit edildi. Kablosuz ag dogrulama farkindaligi zayif olabilir.\n";
        } else if (entry.eventType == "PHISHING_LINK_OPENED") {
            detailStream << "Phishing baglantisi acildi ancak parola girisi tespit edilmedi. Orta seviye farkindalik riski vardir.\n";
        } else if (entry.eventType == "CAPTIVE_PORTAL_VISITED") {
            detailStream << "Captive portal sayfasi ziyaret edildi ancak parola girisi tespit edilmedi.\n";
        } else if (entry.riskLevel == "ORTA RISK") {
            detailStream << "Supheli giris davranisi tespit edildi.\n";
        } else {
            detailStream << "Dusuk riskli veya sinirli veri iceren kayit.\n";
        }

        detailStream << "Ham Kayit      : " << sanitizeRawLine(entry.rawLine) << "\n";
        detailStream << "----------------------------------------\n";
    }

    double averageScore = 0.0;
    if (total > 0)
        averageScore = static_cast<double>(totalScore) / total;

    double highRiskRate = 0.0;
    if (!ipCount.empty())
        highRiskRate = (static_cast<double>(highRiskIps.size()) / ipCount.size()) * 100.0;

    std::string awarenessLevel = "GUCLU";
    if (averageScore >= 75 || highRiskRate >= 50.0)
        awarenessLevel = "KRITIK";
    else if (averageScore >= 45 || highRiskRate >= 25.0)
        awarenessLevel = "GELISTIRILMELI";

    std::stringstream report;
    report << std::fixed << std::setprecision(1);

    report << "=== DETAYLI RISK ANALIZ RAPORU ===\n\n";
    report << "KAPSAM\n";
    report << "Bu rapor, yetkili kurum ici siber farkindalik testi kapsaminda uretilen phishing ve captive portal loglarini degerlendirir.\n";
    report << "Parola degerleri raporda acik olarak saklanmaz; yalnizca parola girisi olup olmadigi degerlendirilir.\n\n";

    report << "YONETICI OZETI\n";
    report << "Farkindalik Seviyesi    : " << awarenessLevel << "\n";
    report << "Kurumsal Risk Endeksi   : " << averageScore << " / 100\n";
    report << "Yuksek Riskli IP Orani  : " << highRiskRate << "%\n";
    report << "Kritik Bulgular         : " << credentialIps.size() << " cihaz/IP phishingte hassas bilgi paylasti, "
           << captivePasswordIps.size() << " cihaz/IP captive portalda parola girdi.\n";
    if (awarenessLevel == "KRITIK") {
        report << "Yonetim Yorumu          : Hassas bilgi paylasimi tespit edildigi icin hedefli egitim ve tekrar test onerilir.\n\n";
    } else if (awarenessLevel == "GELISTIRILMELI") {
        report << "Yonetim Yorumu          : Bazi kullanicilar riskli davranis gostermis. Kisa egitim ve farkindalik hatirlaticilari onerilir.\n\n";
    } else {
        report << "Yonetim Yorumu          : Kritik davranis sinyali sinirli. Mevcut farkindalik seviyesi korunmali ve periyodik test surdurulmalidir.\n\n";
    }

    report << "GENEL OZET\n";
    report << "Toplam Kayit           : " << total << "\n";
    report << "Analiz Edilen Cihaz/IP : " << ipCount.size() << "\n";
    report << "Yuksek Riskli Cihaz/IP : " << highRiskIps.size() << "\n";
    report << "Orta Riskli Kayit      : " << mediumRisk << "\n";
    report << "Dusuk Riskli Kayit     : " << lowRisk << "\n";
    report << "Toplam Risk Skoru      : " << totalScore << "\n";
    report << "Ortalama Risk Skoru    : " << averageScore << "\n";
    report << "Benzersiz IP Sayisi    : " << ipCount.size() << "\n";
    report << "Benzersiz E-posta Sayisi: " << emailCount.size() << "\n\n";

    report << "SENARYO BAZLI BULGULAR\n";
    report << "Phishing link acildi              : " << phishingOpened << " kayit / tekrar. Baglanti acildi, hassas veri girisi yok.\n";
    report << "Phishing kimlik bilgisi girildi   : " << phishingCredentialSubmitted << " kayit / tekrar. " << credentialIps.size() << " cihaz/IP hassas bilgi paylasti.\n";
    report << "Captive portal ziyaret edildi     : " << captiveVisited << " kayit / tekrar. Sahte/ag giris ekrani goruldu, parola yok.\n";
    report << "Captive portal parola girildi     : " << captivePasswordSubmitted << " kayit / tekrar. " << captivePasswordIps.size() << " cihaz/IP kablosuz ag parolasi paylasti sinyali verdi.\n\n";

    report << "ONCELIKLENDIRME MATRISI\n";
    report << "Kritik Oncelik          : " << highRiskIps.size() << " IP. Kimlik bilgisi veya parola girisi yapan kullanicilar.\n";
    report << "Phishing Egitimi        : " << credentialIps.size() << " IP. Sahte giris sayfasi ve alan adi kontrolu egitimi gerekli.\n";
    report << "Wi-Fi Farkindaligi      : " << captivePasswordIps.size() << " IP. SSID dogrulama ve parola paylasmama egitimi gerekli.\n";
    report << "Izleme Onerisi          : Ayni IP'den tekrar eden kayitlar cihaz/kullanici eslestirmesiyle dogrulanmali.\n\n";

    report << "RISK SKORU NASIL OKUNMALI\n";
    report << "0-39  Dusuk Risk        : Sinirli etkilesim veya kritik davranis yok.\n";
    report << "40-69 Orta Risk         : Link acma veya supheli sayfa ziyareti gibi dikkat gerektiren davranis var.\n";
    report << "70-100 Yuksek Risk      : Kimlik bilgisi ya da parola girisi gibi egitim onceligi olan davranis var.\n\n";

    report << "CIHAZ/KULLANICI BAZLI RISK PROFILI\n";
    report << "Not: Bu analizde her IP adresi tek bir bilgisayar/kullanici olarak degerlendirilir. Ayni IP'den gelen tekrarlar ayni profil altinda birlestirilir.\n";
    for (const auto& item : ipCount) {
        const std::string& ip = item.first;
        int phishingLinks = ipPhishingLinkCount[ip];
        int phishingCredentials = ipPhishingCredentialCount[ip];
        int captiveVisitsForIp = ipCaptiveVisitCount[ip];
        int captivePasswordsForIp = ipCaptivePasswordCount[ip];
        int totalIpEvents = item.second;
        int averageIpRisk = totalIpEvents > 0 ? ipRiskScore[ip] / totalIpEvents : 0;

        report << "- IP/Cihaz: " << ip << "\n";
        report << "  Toplam Etkilesim      : " << totalIpEvents << " kayit\n";
        report << "  Ortalama Risk         : " << averageIpRisk << " / 100 (" << riskLevelForScore(averageIpRisk) << ")\n";
        report << "  Phishing Link Acma    : " << phishingLinks << " kez\n";
        report << "  Phishing Form Gonderme: " << phishingCredentials << " kez\n";
        report << "  Captive Portal Ziyaret: " << captiveVisitsForIp << " kez\n";
        report << "  Portal Parola Girisi  : " << captivePasswordsForIp << " kez\n";
        report << "  Gorulen E-postalar    : ";
        if (ipEmails[ip].empty()) {
            report << "YOK";
        } else {
            bool firstEmail = true;
            for (const auto& email : ipEmails[ip]) {
                if (!firstEmail) report << ", ";
                report << email;
                firstEmail = false;
            }
        }
        report << "\n";
        report << "  Ozet Degerlendirme    : ";

        if (phishingCredentials > 0 && captivePasswordsForIp > 0) {
            report << ip << " IP'li cihaz/kullanici hem phishing senaryosunda hassas bilgi paylasmis hem de captive portal ekraninda parola girmistir. ";
            report << "Phishing formu " << phishingCredentials << " kez gonderilmis, captive portal parolasi " << captivePasswordsForIp << " kez girilmistir. ";
            if (phishingCredentials > 1)
                report << "Tekrar eden login/form denemeleri, kullanicinin sahte giris sayfasini ayirt edemedigini gosterir. ";
            report << "Bu profil kritik farkindalik riski tasir; oncelikli birebir egitim ve tekrar test onerilir.";
        } else if (phishingCredentials > 0) {
            report << ip << " IP'li cihaz/kullanici phishing saldirisina yakalanmis ve ";
            report << phishingCredentials << " kez login/form gonderimi yaparak hassas bilgilerini paylasmistir. ";
            if (phishingCredentials > 1)
                report << "Tekrar eden giris denemeleri, kullanicinin sahte giris sayfasini ayirt edemedigini gosterir.";
            else
                report << "Kullaniciya sahte giris sayfasi, alan adi kontrolu ve parola paylasmama egitimi verilmelidir.";
        } else if (captivePasswordsForIp > 0) {
            report << ip << " IP'li cihaz/kullanici captive portal senaryosunda ";
            report << captivePasswordsForIp << " kez parola girisi yapmistir. Kablosuz ag dogrulama ve sahte Wi-Fi farkindaligi egitimi gereklidir.";
        } else if (phishingLinks > 0 || captiveVisitsForIp > 0) {
            report << ip << " IP'li cihaz/kullanici riskli sayfayi ziyaret etmis ancak hassas bilgi paylasimi tespit edilmemistir. Kisa farkindalik hatirlaticisi yeterli olabilir.";
        } else {
            report << ip << " IP'li cihaz/kullanici icin kritik davranis tespit edilmemistir.";
        }
        report << "\n";
        report << "  Olay Turleri          : ";
        bool first = true;
        for (const auto& eventName : ipEvents[ip]) {
            if (!first) report << ", ";
            report << eventName;
            first = false;
        }
        report << "\n\n";
    }

    report << "\nE-POSTA BAZLI DAGILIM\n";
    if (emailCount.empty()) {
        report << "- E-posta bilgisi iceren kayit bulunamadi.\n";
    } else {
        for (const auto& item : emailCount) {
            report << "- " << item.first << " adresi " << item.second << " kez goruldu.\n";
        }
    }

    report << "\nDETAYLI KAYIT ANALIZI\n";
    report << detailStream.str();

    report << "\nSONUC VE DEGERLENDIRME\n";
    if (phishingCredentialSubmitted > 0 || captivePasswordSubmitted > 0) {
        report << "Yuksek riskli davranislar tespit edildi. Kimlik bilgisi veya parola girisi yapan kullanicilar icin hedefli egitim planlanmalidir.\n";
    } else {
        report << "Kritik seviyede hassas veri girisi tespit edilmedi. Link acma veya captive portal ziyareti yapan kullanicilar icin kisa hatirlatici egitim onerilir.\n";
    }

    report << "\nONERILEN AKSIYONLAR\n";
    report << "- Yuksek riskli IP/kullanicilar icin phishing farkindaligi ve sahte giris sayfasi tanima egitimi verilmeli.\n";
    report << "- Captive portalda parola giren kullanicilar icin kurumsal Wi-Fi dogrulama, SSID kontrolu ve parola paylasmama egitimi planlanmali.\n";
    report << "- Gercek parola degerleri toplanmamali; loglarda yalnizca giris yapildi bilgisinin tutulmasi tercih edilmeli.\n";
    report << "- IP adresi kisiyle eslestirilecekse DHCP, envanter veya yetkili kurum ici kullanici listesiyle dogrulama yapilmali.\n";

    return report.str();
}

bool Analyze::saveReport(const std::string& report, const std::string& outputPath) {
    std::ofstream outFile(outputPath);
    if (!outFile.is_open()) {
        return false;
    }

    outFile << report;
    return true;
}
