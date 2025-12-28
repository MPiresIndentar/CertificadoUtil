package br.com.indentar.certificadoutil.exception;

/**
 *
 * @author user
 */
public class ExceptionKeyStore extends RuntimeException{

    public ExceptionKeyStore(String string) {
        super(string);
    }

    public ExceptionKeyStore(String string, Throwable thrwbl) {
        super(string, thrwbl);
    }

    public ExceptionKeyStore(Throwable thrwbl) {
        super(thrwbl);
    }
    
}
