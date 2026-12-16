package vn.edu.hcmute.task.exception;

/** Token sai chữ ký / hết hạn / sai loại / đã bị thu hồi -> 401 (xử lý ở GlobalExceptionHandler). */
public class TokenException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public TokenException(String message) {
        super(message);
    }

    public TokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
