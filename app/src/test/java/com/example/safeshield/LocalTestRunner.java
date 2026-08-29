package com.example.safeshield;

import com.example.safeshield.detector.ThreatDetectorTest;

/**
 * Standalone Java entry point to run our threat detection and model test suite
 * locally without requiring standard JUnit jars or Android SDK build environments.
 */
public class LocalTestRunner {

    public static void main(String[] args) {
        System.out.println("=================================================");
        System.out.println("          SAFESHIELD - LOCAL TEST RUNNER         ");
        System.out.println("=================================================");

        try {
            ThreatDetectorTest testSuite = new ThreatDetectorTest();
            testSuite.runAllTests();
            
            System.out.println("\n>>> SUCCESS: All local unit tests passed successfully! <<<");
            System.out.println("=================================================");
            System.exit(0);
        } catch (Throwable t) {
            System.err.println("\n>>> FAILURE: Test suite run failed! <<<");
            System.err.println("Error details:");
            t.printStackTrace();
            System.err.println("=================================================");
            System.exit(1);
        }
    }
}
