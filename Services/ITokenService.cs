using JwtAuthDemo.Models;

namespace JwtAuthDemo.Services
{
    public interface ITokenService
    {
        string CreateAccessToken(AppUser user);
        (string Token, DateTime ExpiresAt) CreateRefreshToken(string ipAddress);
    }
}
