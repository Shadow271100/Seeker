namespace Seeker.Core;

public enum ProfileSortDirection { None, Ascending, Descending }

public readonly record struct ProfileTableSort(int Column, ProfileSortDirection Direction)
{
    public static ProfileTableSort Default => new(9, ProfileSortDirection.Descending);

    public ProfileTableSort Click(int column) => new(column, Column != column ? ProfileSortDirection.Descending :
        Direction switch
        {
            ProfileSortDirection.Descending => ProfileSortDirection.Ascending,
            ProfileSortDirection.Ascending => ProfileSortDirection.None,
            _ => ProfileSortDirection.Descending
        });

    public IEnumerable<T> Apply<T>(IEnumerable<T> rows, Func<T, IComparable?> key)
    {
        if (Direction == ProfileSortDirection.None) return rows;
        var direction = Direction;
        var comparer = Comparer<IComparable?>.Create((a, b) =>
        {
            if (a is null) return b is null ? 0 : 1;
            if (b is null) return -1;
            int result = a is string x && b is string y
                ? StringComparer.CurrentCultureIgnoreCase.Compare(x, y) : a.CompareTo(b);
            return direction == ProfileSortDirection.Ascending ? Math.Sign(result) : -Math.Sign(result);
        });
        return rows.OrderBy(key, comparer);
    }
}
