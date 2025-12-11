
    public record LoginRequest(string UserNameOrEmail, string Password);
    public record AuthResponse(string AccessToken, string UserName, string Email);

