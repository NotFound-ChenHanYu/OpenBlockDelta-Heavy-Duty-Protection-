package deobf;

import java.util.HashSet;
import java.util.Set;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

/** 与样本无关的指令级工具方法。 */
final class Insns implements Opcodes {
    private Insns() {
    }

    public static boolean isPseudo(AbstractInsnNode n) {
        return n instanceof LabelNode || n instanceof LineNumberNode || n instanceof FrameNode;
    }

    public static Integer intConst(AbstractInsnNode n) {
        if (n == null) return null;
        int op = n.getOpcode();
        if (op >= ICONST_M1 && op <= ICONST_5) return op - ICONST_0;
        if (op == BIPUSH || op == SIPUSH) return ((IntInsnNode) n).operand;
        if (op == LDC && ((LdcInsnNode) n).cst instanceof Integer i) return i;
        return null;
    }

    public static Long longConst(AbstractInsnNode n) {
        if (n == null) return null;
        int op = n.getOpcode();
        if (op == LCONST_0) return 0L;
        if (op == LCONST_1) return 1L;
        if (op == LDC && ((LdcInsnNode) n).cst instanceof Long l) return l;
        return null;
    }

    public static String stringConst(AbstractInsnNode n) {
        if (n != null && n.getOpcode() == LDC && ((LdcInsnNode) n).cst instanceof String s) return s;
        return null;
    }

    public static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new IntInsnNode(BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new IntInsnNode(SIPUSH, v);
        return new LdcInsnNode(v);
    }

    public static AbstractInsnNode pushLong(long v) {
        if (v == 0L) return new InsnNode(LCONST_0);
        if (v == 1L) return new InsnNode(LCONST_1);
        return new LdcInsnNode(v);
    }

    public static Set<LabelNode> barrierLabels(MethodNode m) {
        Set<LabelNode> s = new HashSet<>();
        for (AbstractInsnNode n : m.instructions) {
            if (n instanceof JumpInsnNode j) s.add(j.label);
            else if (n instanceof TableSwitchInsnNode t) { s.add(t.dflt); s.addAll(t.labels); }
            else if (n instanceof LookupSwitchInsnNode l) { s.add(l.dflt); s.addAll(l.labels); }
        }
        for (TryCatchBlockNode t : m.tryCatchBlocks) {
            s.add(t.start); s.add(t.end); s.add(t.handler);
        }
        return s;
    }

    public static AbstractInsnNode prevReal(AbstractInsnNode n, Set<LabelNode> barriers) {
        AbstractInsnNode p = n.getPrevious();
        while (p != null && isPseudo(p)) {
            if (p instanceof LabelNode l && barriers != null && barriers.contains(l)) return null;
            p = p.getPrevious();
        }
        return p;
    }

    public static AbstractInsnNode nextReal(AbstractInsnNode n) {
        AbstractInsnNode p = n.getNext();
        while (p != null && isPseudo(p)) p = p.getNext();
        return p;
    }

    public static AbstractInsnNode resolveJump(AbstractInsnNode n) {
        int guard = 0;
        while (n != null && isPseudo(n)) n = n.getNext();
        while (n != null && n.getOpcode() == GOTO && guard++ < 1000) {
            n = ((JumpInsnNode) n).label;
            while (n != null && isPseudo(n)) n = n.getNext();
        }
        return n;
    }

    public static LabelNode labelBefore(MethodNode m, AbstractInsnNode target) {
        AbstractInsnNode p = target.getPrevious();
        while (p != null && isPseudo(p)) {
            if (p instanceof LabelNode l) return l;
            p = p.getPrevious();
        }
        LabelNode l = new LabelNode();
        m.instructions.insertBefore(target, l);
        return l;
    }

    public static boolean canThrow(AbstractInsnNode n) {
        if (isPseudo(n)) return false;
        int op = n.getOpcode();
        if (op == NOP) return false;
        if (op >= ACONST_NULL && op <= LDC && !(n instanceof LdcInsnNode l && (l.cst instanceof Type || l.cst instanceof Handle || l.cst instanceof ConstantDynamic))) return false;
        if (op >= ILOAD && op <= ALOAD) return false;
        if (op >= ISTORE && op <= ASTORE) return false;
        if (op >= POP && op <= SWAP) return false;
        if (op >= IADD && op <= LXOR) return op == IDIV || op == LDIV || op == IREM || op == LREM;
        if (op == IINC || (op >= I2L && op <= I2S) || (op >= LCMP && op <= DCMPG)) return false;
        if (op >= IFEQ && op <= GOTO) return false;
        if (op == IFNULL || op == IFNONNULL) return false;
        return true;
    }

    public static boolean isSimpleConst1(AbstractInsnNode n) {
        if (n == null) return false;
        int op = n.getOpcode();
        if (op == ACONST_NULL || (op >= ICONST_M1 && op <= ICONST_5) || op == FCONST_0 || op == FCONST_1 || op == FCONST_2
                || op == BIPUSH || op == SIPUSH) return true;
        if (op == LDC) {
            Object c = ((LdcInsnNode) n).cst;
            return !(c instanceof Long || c instanceof Double || c instanceof ConstantDynamic);
        }
        return false;
    }

    public static boolean isSimpleConst2(AbstractInsnNode n) {
        if (n == null) return false;
        int op = n.getOpcode();
        if (op == LCONST_0 || op == LCONST_1 || op == DCONST_0 || op == DCONST_1) return true;
        return op == LDC && (((LdcInsnNode) n).cst instanceof Long || ((LdcInsnNode) n).cst instanceof Double);
    }

    public static String escapeTsv(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }

}
