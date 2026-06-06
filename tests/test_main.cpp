#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "../src/siem.hpp"

TEST_CASE("SIEM Engine Verification") {
    SiemEngine engine;

    SUBCASE("DDoS: Positive & Negative") {
        for(int i = 0; i < 5; ++i) {
            engine.addLogEntry({"10:00", "1.1.1.1", 80, "REQ"});
        }
        CHECK(engine.detectDdos(4).size() == 1); // Positive
        CHECK(engine.detectDdos(10).empty());    // Negative
    }

    SUBCASE("Brute Force: Positive & Negative") {
        engine.addLogEntry({"10:00", "2.2.2.2", 22, "FAILED"});
        engine.addLogEntry({"10:01", "2.2.2.2", 22, "FAILED"});
        engine.addLogEntry({"10:02", "2.2.2.2", 22, "SUCCESS"});
        
        CHECK(engine.detectBruteForce(1).size() == 1); // Positive
        CHECK(engine.detectBruteForce(5).empty());     // Negative
    }

    SUBCASE("Port Scanning: Positive") {
        engine.addLogEntry({"10:00", "3.3.3.3", 21, "REQ"});
        engine.addLogEntry({"10:00", "3.3.3.3", 22, "REQ"});
        engine.addLogEntry({"10:00", "3.3.3.3", 80, "REQ"});
        
        auto scanners = engine.detectPortScanning(2);
        REQUIRE(scanners.size() == 1);
        CHECK(scanners[0] == "3.3.3.3");
    }

    SUBCASE("Exception Handling: Invalid Paths") {
        CHECK_THROWS_AS(engine.loadLogs("C:\\Windows\\logs.txt"), SiemException);
        CHECK_THROWS_AS(engine.loadLogs("non_existent_file.log"), SiemException);
    }
}