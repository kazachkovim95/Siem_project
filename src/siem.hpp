#ifndef SIEM_HPP
#define SIEM_HPP

#include <string>
#include <vector>
#include <stdexcept>

/**
 * @brief Исключение, возникающее при ошибках работы SIEM системы.
 */
class SiemException : public std::runtime_error {
public:
    explicit SiemException(const std::string& message) : std::runtime_error(message) {}
};

/**
 * @brief Структура для хранения одной записи сетевого лога.
 */
struct LogEntry {
    std::string timestamp;
    std::string ip;
    int port;
    std::string status;
};

/**
 * @brief Класс анализатора сетевых угроз (SIEM).
 */
class SiemEngine {
private:
    std::vector<LogEntry> logs;

public:
    /**
     * @brief Загружает и парсит лог-файл.
     * @param filePath Путь к файлу логов (только относительный).
     * @throws SiemException При неверном пути, отсутствии файла или ошибках формата.
     */
    void loadLogs(const std::string& filePath);

    /**
     * @brief Обнаружение DDoS-атак по превышению лимита запросов.
     * @param threshold Максимальное количество запросов с одного IP.
     * @return Вектор IP-адресов нарушителей.
     */
    std::vector<std::string> detectDdos(size_t threshold) const;

    /**
     * @brief Обнаружение Brute-Force атак по статусу FAILED.
     * @param threshold Порог неудачных попыток аутентификации.
     * @return Вектор IP-адресов нарушителей.
     */
    std::vector<std::string> detectBruteForce(size_t threshold) const;

    /**
     * @brief Обнаружение сканирования портов.
     * @param minPortsUnique Минимальное количество уникальных портов для фиксации.
     * @return Вектор IP-адресов сканеров.
     */
    std::vector<std::string> detectPortScanning(size_t minPortsUnique) const;

    /**
     * @brief Обнаружение обращений к запрещенным портам (Honeypot).
     * @param criticalPort Номер отслеживаемого порта.
     * @return Вектор IP-адресов нарушителей.
     */
    std::vector<std::string> detectSuspiciousPortAccess(int criticalPort) const;

    /**
     * @brief Очистка данных в оперативной памяти.
     */
    void clearLogs() noexcept { logs.clear(); }

    /**
     * @brief Ручное добавление записи (преимущественно для тестов).
     * @param entry Объект записи лога.
     */
    void addLogEntry(const LogEntry& entry) { logs.push_back(entry); }
};

#endif // SIEM_HPP
