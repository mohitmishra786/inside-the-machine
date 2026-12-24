// Lab 6.1: make this function compile and behave like the original.
//
// This is what Ghidra shows for stamp in postage.so, without any notes. It
// takes an array of letters and returns the price of all of them. Give the
// array its struct, use names that say something, write the divisions as
// divisions, and use only types that the C standard knows.
//
// Check it with: make exercise CH=06 N=1

uint stamp(long param_1,uint param_2)

{
  uint uVar1;
  ushort *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  if ((int)param_2 < 1) {
    uVar5 = 0;
  }
  else {
    puVar2 = (ushort *)(param_1 + 6);
    uVar4 = 0;
    uVar5 = 0;
    do {
      uVar1 = (*puVar2 >> 1) / 0x19;
      if (0xc < (byte)puVar2[1]) {
        return ~uVar4;
      }
      uVar3 = uVar1 * 0x14 + 0x55;
      if (0xaa < (byte)((byte)puVar2[1] * -0x55)) {
        uVar3 = uVar1 * 0x18 + 0x66;
      }
      if ((*(byte *)((long)puVar2 + 3) & 4) != 0) {
        uVar3 = uVar3 * 3 >> 1;
      }
      uVar4 = uVar4 + 1;
      *(uint *)(puVar2 + 3) = uVar3;
      uVar5 = uVar5 + uVar3;
      puVar2 = puVar2 + 8;
    } while (param_2 != uVar4);
  }
  return uVar5;
}
