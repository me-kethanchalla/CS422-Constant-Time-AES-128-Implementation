#include "pin.H"
#include <iostream>
#include <fstream>

using std::cerr;
using std::endl;
using std::ofstream;

// Counters
UINT64 totalInstructions = 0;
UINT64 loadCount = 0;
UINT64 storeCount = 0;

// Instruction counter
VOID CountInstruction() {
    totalInstructions++;
}

// Load counter
VOID CountLoad() {
    loadCount++;
}

// Store counter
VOID CountStore() {
    storeCount++;
}

// Instrumentation function
VOID Instruction(INS ins, VOID *v) {
    // Count every instruction
    INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CountInstruction, IARG_END);

    // Count memory reads
    if (INS_IsMemoryRead(ins)) {
        INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CountLoad, IARG_END);
    }

    // Count memory writes
    if (INS_IsMemoryWrite(ins)) {
        INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CountStore, IARG_END);
    }
}

// Final output
VOID Fini(INT32 code, VOID *v) {
    UINT64 memoryAccesses = loadCount + storeCount;
    UINT64 otherInstructions = totalInstructions - memoryAccesses;

    UINT64 timeMetric = 5 * memoryAccesses + otherInstructions;
    
    // Calculate Cycles Per Instruction (CPI) assuming timeMetric = total cycles
    double cpi = (totalInstructions > 0) ? (double)timeMetric / totalInstructions : 0.0;

    cerr << "===============================" << endl;
    cerr << "Total Instructions : " << totalInstructions << endl;
    cerr << "Loads              : " << loadCount << endl;
    cerr << "Stores             : " << storeCount << endl;
    cerr << "Memory Accesses    : " << memoryAccesses << endl;
    cerr << "Other Instructions : " << otherInstructions << endl;
    cerr << "Estimated Time     : " << timeMetric << endl;
    cerr << "CPI                : " << cpi << endl;
    cerr << "===============================" << endl;
}

// Main
int main(int argc, char *argv[]) {
    if (PIN_Init(argc, argv)) {
        cerr << "PIN Init Failed" << endl;
        return 1;
    }

    INS_AddInstrumentFunction(Instruction, 0);
    PIN_AddFiniFunction(Fini, 0);

    PIN_StartProgram(); 

    return 0;
}
