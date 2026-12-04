package com.retroshark.app;
/** Physical Android key codes to workspace actions. Global hotkeys use physical codes. */
final class ControllerMap {
 static final String[] NAMES={"Up","Down","Left","Right","Confirm / Edit Byte","Back / Cancel","Backspace","Submit / Save","Previous Tab","Next Tab","Edit Selected","Hold Peek","Clear Active Tab","Undo Write","Redo Write","Search","Memory Editor","Saved List","Cheats","Settings","Previous Page","Next Page","Memory Analysis","Keyboard Symbols (dialogs)"};
 static final int[] LOGICAL={19,20,21,22,96,97,99,108,102,103,100,104,105,131,132,133,134,135,136,137,138,139,140,141};
 static final int[] DEFAULTS={19,20,21,22,96,97,99,108,102,103,100,0,105,0,0,0,0,0,0,0,0,0,0,104};
 static int translate(int[] bindings,int physical){if(physical==0)return 0;for(int i=0;i<bindings.length;i++)if(bindings[i]==physical)return LOGICAL[i];for(int code:LOGICAL)if(code==physical)return 0;return physical;}
 static void assign(int[] bindings,int action,int physical){if(physical<0||physical==109)throw new IllegalArgumentException("Select is reserved for global hotkeys.");int previous=bindings[action];for(int i=0;i<bindings.length;i++)if(i!=action&&physical!=0&&bindings[i]==physical)bindings[i]=previous;bindings[action]=physical;}
}
