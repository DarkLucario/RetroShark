package com.retroshark.app;
import java.math.*;
final class NumericFieldsJava {
    static String evaluate(String text){
        String valueText=text.trim();
        if(valueText.matches("(?i)[0-9a-f]{1,16}[hr]")){
            boolean reverse=valueText.endsWith("r")||valueText.endsWith("R");String digits=valueText.substring(0,valueText.length()-1);
            if(reverse){if((digits.length()&1)!=0)digits="0"+digits;StringBuilder b=new StringBuilder();for(int i=digits.length();i>0;i-=2)b.append(digits.substring(i-2,i));digits=b.toString();}
            return new BigInteger(digits,16).toString();
        }
        if(valueText.matches("(?i)[+-]?0x[0-9a-f]+")){boolean negative=valueText.startsWith("-");String digits=valueText.replaceFirst("(?i)^[+-]?0x","");return (negative?new BigInteger(digits,16).negate():new BigInteger(digits,16)).toString();}
        Parser p=new Parser(valueText.replaceFirst("^=\\s*",""));BigDecimal value=p.expression();p.space();
        if(p.at!=p.text.length())throw new IllegalArgumentException("Invalid expression.");
        return value.stripTrailingZeros().toPlainString();
    }
    private static final class Parser {
        final String text;int at,depth;
        Parser(String s){text=s;if(s.length()>256)throw new IllegalArgumentException("Expression is too long.");}
        void space(){while(at<text.length()&&Character.isWhitespace(text.charAt(at)))at++;}
        boolean take(char c){space();if(at<text.length()&&text.charAt(at)==c){at++;return true;}return false;}
        BigDecimal expression(){BigDecimal v=term();for(;;){if(take('+'))v=v.add(term());else if(take('-'))v=v.subtract(term());else return v;}}
        BigDecimal term(){BigDecimal v=factor();for(;;){if(take('*'))v=v.multiply(factor());else if(take('/'))v=v.divide(factor(),MathContext.DECIMAL128);else return v;}}
        BigDecimal factor(){
            if(++depth>24)throw new IllegalArgumentException("Expression nesting is too deep.");
            try{
                if(take('+'))return factor();if(take('-'))return factor().negate();
                if(take('(')){BigDecimal v=expression();if(!take(')'))throw new IllegalArgumentException("Missing closing parenthesis.");return v;}
                space();int start=at;
                while(at<text.length()&&(Character.isDigit(text.charAt(at))||text.charAt(at)=='.'))at++;
                if(at<text.length()&&(text.charAt(at)=='e'||text.charAt(at)=='E')){at++;if(at<text.length()&&(text.charAt(at)=='+'||text.charAt(at)=='-'))at++;while(at<text.length()&&Character.isDigit(text.charAt(at)))at++;}
                if(start==at)throw new IllegalArgumentException("Enter a number.");
                BigDecimal v=new BigDecimal(text.substring(start,at));if(Math.abs(v.scale())>400)throw new IllegalArgumentException("Value is out of range.");return v;
            }finally{depth--;}
        }
    }
    /**
     * Smallest value kind that holds a plain number: Byte -128..255, Word -32768..65535,
     * Dword -2^31..2^32-1, Qword -2^63..2^64-1; decimals are Float (up to 7 significant digits) or Double.
     * Returns -1 for anything else (ranges, groups, text, type suffixes, hex).
     */
    static int fittingKind(String text){
        String v=text==null?"":text.trim().replace(",","");
        if(v.matches("-?[0-9]{1,20}")){
            java.math.BigInteger n=new java.math.BigInteger(v);
            long[][] limits={{-128,255},{-32768,65535},{-2147483648L,4294967295L}};
            for(int kind=0;kind<3;kind++)if(n.compareTo(java.math.BigInteger.valueOf(limits[kind][0]))>=0&&n.compareTo(java.math.BigInteger.valueOf(limits[kind][1]))<=0)return kind;
            java.math.BigInteger low=java.math.BigInteger.valueOf(Long.MIN_VALUE),high=java.math.BigInteger.ONE.shiftLeft(64).subtract(java.math.BigInteger.ONE);
            return n.compareTo(low)>=0&&n.compareTo(high)<=0?3:-1;
        }
        if(v.matches("-?([0-9]+[.][0-9]*|[.][0-9]+)([eE][-+]?[0-9]+)?")){
            try{double d=Double.parseDouble(v);if(Double.isInfinite(d))return -1;
                String digits=v.replaceFirst("[eE].*$","").replaceAll("[^0-9]","").replaceFirst("^0+","").replaceFirst("0+$","");
                return digits.length()<=7&&Math.abs(d)<=Float.MAX_VALUE?4:5;}catch(NumberFormatException e){return -1;}
        }
        return -1;
    }
    static int typeSuffix(String text){
        String s=text.trim();if(s.length()<2)return -1;
        switch(Character.toUpperCase(s.charAt(s.length()-1))){case 'A':return 0;case 'B':return 1;case 'W':return 2;case 'D':return 3;case 'Q':return 4;case 'F':return 5;case 'E':return 6;case 'X':return 7;default:return -1;}
    }
    static String editRange(int kind){switch(kind){case 0:return "-128 to 255";case 1:return "-32768 to 65535";case 2:case 6:return "-2147483648 to 4294967295";case 3:return "-9223372036854775808 to 18446744073709551615";case 4:return "finite 32-bit float";case 5:return "finite 64-bit float";default:throw new IllegalArgumentException("Invalid type.");}}
    static byte[] edited(String input,boolean add,byte[] before,int kind,long address,boolean signed,int byteOrder,String key){
        int suffix=typeSuffix(input);if(suffix>=0){if(suffix!=kind+1)throw new IllegalArgumentException("Type suffix does not match this value.");input=input.trim().substring(0,input.trim().length()-1);}
        BigDecimal value=new BigDecimal(evaluate(input));
        if(add)value=value.add(new BigDecimal(LiveValue.display(before,kind,address,signed,byteOrder,key)));
        String text=kind==4||kind==5?value.toPlainString():value.toBigIntegerExact().toString();
        try{return LiveValue.encode(text,kind,address,byteOrder,key);}catch(IllegalArgumentException error){throw new IllegalArgumentException(LiveValue.TYPES[kind+1]+" accepts "+editRange(kind)+"; this value does not fit.",error);}
    }
}
