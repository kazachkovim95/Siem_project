#include "siem.hpp"
#include <iostream>
#include <fstream>
#include <random>
#include <iomanip>
#include <sstream>

/**
 * @brief Генерирует лог-файл со случайным легитимным трафиком и СЛУЧАЙНЫМИ IP-адресами атак.
 */
void generateDynamicLogs(const std::string& filePath, size_t normalTrafficLines) {
    std::ofstream file(filePath);
    if (!file.is_open()) {
        std::cerr << "[ОШИБКА] Не удалось создать файл логов.\n";
        return;
    }

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> disOctet(1, 254);
    std::uniform_int_distribution<> disHour(0, 23);
    std::uniform_int_distribution<> disMinSec(0, 59);
    std::uniform_int_distribution<> disPortChoice(1, 3);
    std::uniform_int_distribution<> disStatus(1, 10);

    int standardPorts[] = {80, 443, 8080};

    // 1. Генерация уникального фонового (нормального) трафика
    for (size_t i = 0; i < normalTrafficLines; ++i) {
        std::stringstream ss;
        ss << std::setw(2) << std::setfill('0') << disHour(gen) << ":"
           << std::setw(2) << std::setfill('0') << disMinSec(gen) << ":"
           << std::setw(2) << std::setfill('0') << disMinSec(gen);
        
        std::string ip = "192.168.1." + std::to_string(disOctet(gen));
        int port = standardPorts[disPortChoice(gen) - 1];
        std::string status = (disStatus(gen) > 2) ? "SUCCESS" : "FAILED";

        file << ss.str() << " " << ip << " " << port << " " << status << "\n";
    }

    // 2. ГЕНЕРАЦИЯ СЛУЧАЙНЫХ УГРОЗ (каждый раз новые IP-адреса)
    
    // Случайный IP для DDoS (15 запросов на порт 80)
    std::string ddosIp = std::to_string(disOctet(gen)) + "." + std::to_string(disOctet(gen)) + ".99.99";
    for (int i = 0; i < 15; ++i) {
        file << "23:50:" << std::setw(2) << std::setfill('0') << i << " " << ddosIp << " 80 REQ\n";
    }

    // Случайный IP для Brute-Force SSH (6 отказов подряд)
    std::string bruteIp = "10.0." + std::to_string(disOctet(gen)) + "." + std::to_string(disOctet(gen));
    for (int i = 0; i < 6; ++i) {
        file << "23:51:" << std::setw(2) << std::setfill('0') << i << " " << bruteIp << " 22 FAILED\n";
    }

    // Случайный IP для Port Scanning (5 разных портов)
    std::string scanIp = "185.220." + std::to_string(disOctet(gen)) + ".10";
    int scanPorts[] = {21, 22, 23, 25, 80};
    for (int i = 0; i < 5; ++i) {
        file << "23:52:" << std::setw(2) << std::setfill('0') << i << " " << scanIp << " " << scanPorts[i] << " REQ\n";
    }

    // Случайный IP для Honeypot (обращение к запрещенному порту 23)
    std::string honeypotIp = "172.16." + std::to_string(disOctet(gen)) + ".5";
    file << "23:59:59 " << honeypotIp << " 23 REQ\n";

    std::cout << "[УСПЕХ] База логов успешно обновлена! Все IP-адреса атак полностью рандомизированы.\n";
}

/**
 * @brief Читает файл логов и выводит его содержимое в консоль.
 */
void printRawLogs(const std::string& filePath) {
    std::ifstream file(filePath);
    if (!file.is_open()) {
        std::cout << "[ИНФО] Файл логов еще не создан. Сначала выберите пункт 1.\n";
        return;
    }

    std::cout << "\n--- СЫРЫЕ ЛОГИ СЕТЕВОГО ТРАФИКА (Формат: Время | IP | Порт | Статус) ---\n";
    std::string line;
    size_t counter = 0;
    while (std::getline(file, line)) {
        std::cout << line << "\n";
        counter++;
    }
    std::cout << "------------------------------------------------------------------------\n";
    std::cout << "Всего строк в текущем файле: " << counter << "\n";
}

int main(int argc, char* argv[]) {
    std::string logPath = "dynamic_traffic.log";
    if (argc >= 2) {
        logPath = argv[1];
    }

    SiemEngine engine;
    int menuChoice = -1;

    std::cout << "=========================================================\n";
    std::cout << "      ДОБРО ПОЖАЛОВАТЬ В СИМУЛЯТОР СИСТЕМЫ SIEM         \n";
    std::cout << "=========================================================\n";

    while (true) {
        std::cout << "\n[МЕНЮ УПРАВЛЕНИЯ]:\n";
        std::cout << "1. Сгенерировать новые случайные логи (сброс старых)\n";
        std::cout << "2. Посмотреть сырые логи в файле\n";
        std::cout << "3. Запустить SIEM-анализ сетевых угроз\n";
        std::cout << "0. Выйти из программы\n";
        std::cout << "Выберите действие: ";
        
        if (!(std::cin >> menuChoice)) {
            std::cout << "[ОШИБКА] Некорректный ввод. Пожалуйста, введите число.\n";
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            continue;
        }

        if (menuChoice == 0) {
            std::cout << "Завершение работы SIEM. Безопасной работы!\n";
            break;
        }

        try {
            switch (menuChoice) {
                case 1:
                    // Генерируем 30 строк фонового шума + гарантированные паттерны атак
                    generateDynamicLogs(logPath, 30);
                    break;

                case 2:
                    printRawLogs(logPath);
                    break;

                case 3:
                    std::cout << "[АНАЛИЗ] Загрузка файла логов в движок SIEM...\n";
                    engine.clearLogs(); // Очищаем старые данные в памяти перед новым анализом
                    engine.loadLogs(logPath);

                    {
                        auto ddosAlerts = engine.detectDdos(10);
                        auto bruteAlerts = engine.detectBruteForce(4);
                        auto scanners = engine.detectPortScanning(4);
                        auto honeypotAlerts = engine.detectSuspiciousPortAccess(23);

                        std::cout << "\n=======================================================\n";
                        std::cout << "                SIEM DETECTION REPORT                  \n";
                        std::cout << "=======================================================\n";

                        bool threatsFound = false;

                        for (const auto& ip : ddosAlerts) {
                            std::cout << "[ALERT] Превышен порог запросов (DDoS) -> IP: " << ip << " (Action: Rate-Limit)\n";
                            threatsFound = true;
                        }
                        for (const auto& ip : bruteAlerts) {
                            std::cout << "[ALERT] Обнаружен подбор паролей (Brute-Force) -> IP: " << ip << " (Action: Ban Port 22)\n";
                            threatsFound = true;
                        }
                        for (const auto& ip : scanners) {
                            std::cout << "[ALERT] Активность сканирования портов (Port Scanning) -> IP: " << ip << " (Action: Drop Packets)\n";
                            threatsFound = true;
                        }
                        for (const auto& ip : honeypotAlerts) {
                            std::cout << "[CRITICAL] Срабатывание ловушки (Honeypot Breach - Port 23) -> IP: " << ip << " (Action: Blackhole)\n";
                            threatsFound = true;
                        }

                        if (!threatsFound) {
                            std::cout << "[ОК] Сетевых угроз и аномалий не обнаружено. Система в безопасности.\n";
                        }
                        std::cout << "=======================================================\n";
                    }
                    break;

                default:
                    std::cout << "[ПРЕДУПРЕЖДЕНИЕ] Неверный пункт меню. Попробуйте еще раз.\n";
                    break;
            }
        } catch (const SiemException& ex) {
            std::cerr << "[SIEM KERNEL ERROR] " << ex.what() << "\n";
        } catch (const std::exception& ex) {
            std::cerr << "[SYSTEM CRASH] " << ex.what() << "\n";
        }
    }

    return 0;
}
